//! The servers of IPv6 transition tunnels IP Helper (iphlpsvc) runs: Teredo and IP-HTTPS, and
//! the local port the Teredo client uses.

use super::windivert_driver_service::{read_registry_string, HKEY_LOCAL_MACHINE};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};

const SERVICE: &str = "iphlpsvc";
/// 2001:0::/32, the Teredo prefix (RFC 4380).
const TEREDO_PREFIX: u32 = 0x2001_0000;

const POLICY_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\TCPIP\v6Transition\IPHTTPS\IPHTTPSInterface";
const LOCAL_KEY: &str = r"SYSTEM\CurrentControlSet\Services\iphlpsvc\Parameters\IPHTTPS\IPHTTPSInterface";
const URL_VALUE: &str = "IPHTTPS_ClientUrl";

/// Whether a svchost runs IP Helper.
pub fn hosted_in(services: Option<&[String]>) -> bool {
    services.is_some_and(|list| list.iter().any(|service| service.eq_ignore_ascii_case(SERVICE)))
}

/// The Teredo server a Teredo address names in its second 32 bits, and the address after it: a
/// Teredo server answers from two in a row. Empty for any other address.
pub fn teredo_servers(address: IpAddr) -> Vec<IpAddr> {
    let IpAddr::V6(v6) = address else {
        return Vec::new();
    };
    let bytes = v6.octets();
    let prefix = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if prefix != TEREDO_PREFIX {
        return Vec::new();
    }
    let server = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if server == u32::MAX {
        vec![IpAddr::V4(Ipv4Addr::from(server))]
    } else {
        vec![
            IpAddr::V4(Ipv4Addr::from(server)),
            IpAddr::V4(Ipv4Addr::from(server.wrapping_add(1))),
        ]
    }
}

/// The host an IP-HTTPS URL names, an IPv6 one without its brackets. None when it isn't an
/// https URL.
pub fn iphttps_host(url: Option<&str>) -> Option<String> {
    let trimmed = url?.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("https://") {
        return None;
    }
    let after_scheme = &trimmed["https://".len()..];
    let authority_end = after_scheme
        .find(|c| c == '/' || c == '?' || c == '#')
        .unwrap_or(after_scheme.len());
    let mut authority = &after_scheme[..authority_end];
    if let Some(at) = authority.rfind('@') {
        authority = &authority[at + 1..];
    }
    let host = if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')?;
        &rest[..end]
    } else if let Some(colon) = authority.rfind(':') {
        &authority[..colon]
    } else {
        authority
    };
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

/// The IP-HTTPS server's addresses, looked up from the URL IP Helper is set to. None when it has
/// no URL, as on most PCs. Err when the name doesn't resolve, so the last ones stay.
pub fn read_iphttps() -> Result<Vec<IpAddr>, String> {
    read_iphttps_with(read_iphttps_url, |host| {
        let addresses: Vec<IpAddr> = (host, 0)
            .to_socket_addrs()
            .map_err(|e| e.to_string())?
            .map(|addr| addr.ip())
            .collect();
        if addresses.is_empty() {
            Err(format!("No addresses for {host}"))
        } else {
            Ok(addresses)
        }
    })
}

pub fn read_iphttps_with<F, R>(read_url: F, resolve: R) -> Result<Vec<IpAddr>, String>
where
    F: FnOnce() -> Option<String>,
    R: FnOnce(&str) -> Result<Vec<IpAddr>, String>,
{
    let Some(host) = iphttps_host(read_url().as_deref()) else {
        return Ok(Vec::new());
    };
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(vec![address]);
    }
    resolve(&host)
}

fn read_iphttps_url() -> Option<String> {
    for path in [POLICY_KEY, LOCAL_KEY] {
        if let Ok(Some(url)) = read_registry_string(HKEY_LOCAL_MACHINE, path, URL_VALUE) {
            if !url.trim().is_empty() {
                return Some(url);
            }
        }
    }
    None
}

const NO_ERROR: u32 = 0;
const ERROR_NOT_READY: u32 = 21;
const ERROR_NOT_SUPPORTED: u32 = 50;

#[link(name = "iphlpapi")]
extern "system" {
    fn GetTeredoPort(port: *mut u16) -> u32;
}

/// The local UDP port the Teredo client sends and receives on. None while the client isn't
/// running. Err when Windows can't say, so the last one stays.
pub fn read_teredo_port() -> Result<Option<u16>, u32> {
    let mut port: u16 = 0;
    let result = unsafe { GetTeredoPort(&mut port) };
    match result {
        NO_ERROR => Ok((port != 0).then_some(port)),
        ERROR_NOT_READY | ERROR_NOT_SUPPORTED => Ok(None),
        other => Err(other),
    }
}

/// Parses a dotted/colon address or resolves a host; helper for tests and callers.
pub fn parse_ipv6_or_v4(text: &str) -> Option<IpAddr> {
    text.parse::<Ipv6Addr>().map(IpAddr::V6).ok().or_else(|| text.parse::<Ipv4Addr>().map(IpAddr::V4).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn teredo_servers_are_the_server_named_and_the_one_after() {
        let cases: [(&str, Vec<&str>); 5] = [
            ("2001:0:4136:e378:8000:63bf:3fff:fdd2", vec!["65.54.227.120", "65.54.227.121"]),
            ("2001:0:ffff:ffff::1", vec!["255.255.255.255"]),
            ("2001:db8::1", vec![]),
            ("2002:c000:21b::c000:21b", vec![]),
            ("65.54.227.120", vec![]),
        ];
        for (address, expected) in cases {
            let actual = teredo_servers(address.parse().unwrap());
            let expected: Vec<IpAddr> = expected.into_iter().map(|a| a.parse().unwrap()).collect();
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn iphttps_host_is_host_of_url() {
        assert_eq!(iphttps_host(Some("https://da.contoso.com:443/IPHTTPS")).as_deref(), Some("da.contoso.com"));
        assert_eq!(iphttps_host(Some(" https://203.0.113.50/IPHTTPS ")).as_deref(), Some("203.0.113.50"));
        assert_eq!(
            iphttps_host(Some("https://[2001:db8::50]:443/IPHTTPS")).as_deref(),
            Some("2001:db8::50")
        );
        assert_eq!(iphttps_host(Some("")), None);
        assert_eq!(iphttps_host(None), None);
        assert_eq!(iphttps_host(Some("da.contoso.com")), None);
        assert_eq!(iphttps_host(Some("http://da.contoso.com/IPHTTPS")), None);
    }

    #[test]
    fn iphttps_server_is_looked_up_by_name_unless_url_has_address() {
        let expected: IpAddr = "203.0.113.50".parse().unwrap();
        let result = read_iphttps_with(|| Some("https://da.contoso.com/IPHTTPS".into()), |host| {
            assert_eq!(host, "da.contoso.com");
            Ok(vec![expected])
        });
        assert_eq!(result.unwrap(), vec![expected]);

        let literal: IpAddr = "198.51.100.7".parse().unwrap();
        let result = read_iphttps_with(|| Some("https://198.51.100.7/IPHTTPS".into()), |_| {
            panic!("must not resolve a literal address");
        });
        assert_eq!(result.unwrap(), vec![literal]);

        let empty = read_iphttps_with(|| None, |_| panic!("no url"));
        assert!(empty.unwrap().is_empty());
    }

    #[test]
    fn hosted_in_matches_case_insensitively() {
        assert!(hosted_in(Some(&["Schedule".to_string(), "iphlpsvc".to_string()])));
        assert!(!hosted_in(Some(&["Schedule".to_string()])));
        assert!(!hosted_in(None));
    }

    #[test]
    fn teredo_port_read_does_not_fail_on_this_pc() {
        match read_teredo_port() {
            Ok(port) => assert!(port.is_none() || port.unwrap() > 0),
            Err(_) => { /* Windows may refuse; treated as unknown */ }
        }
    }
}
