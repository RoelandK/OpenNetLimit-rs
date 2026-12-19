//! The far ends of Windows' own VPN connections (SSTP, L2TP, PPTP, IKEv2), read from RAS: the
//! server each one's encrypted side goes to.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// RASCONNW and RASCONNSTATUSW as 64-bit Windows 7 and later lay them out: ras.h packs them to
/// four bytes, so the connection's handle starts at byte 4. RAS turns down any other size.
pub const RAS_CONN_SIZE: usize = 1388;
pub const RAS_CONN_STATUS_SIZE: usize = 608;
const HANDLE_OFFSET: usize = 4;
const REMOTE_END_POINT_OFFSET: usize = 584;

const END_POINT_IPV4: i32 = 1;
const END_POINT_IPV6: i32 = 2;
const ERROR_BUFFER_TOO_SMALL: i32 = 603;

const SERVICES: &[&str] = &["RasMan", "SstpSvc", "IKEEXT", "PolicyAgent"];

/// Namespace mirroring the C# static `WindowsVpnServers` class.
pub struct WindowsVpnServers;

impl WindowsVpnServers {
    pub fn hosted_in(services: Option<&[String]>) -> bool {
        hosted_in(services)
    }

    pub fn remote_endpoint(status: &[u8]) -> Option<IpAddr> {
        remote_endpoint(status)
    }

    pub fn read() -> Result<Vec<IpAddr>, i32> {
        read()
    }
}

/// Whether a svchost runs one of the services that carry Windows' own VPNs.
pub fn hosted_in(services: Option<&[String]>) -> bool {
    let Some(services) = services else {
        return false;
    };
    services
        .iter()
        .any(|service| SERVICES.iter().any(|known| service.eq_ignore_ascii_case(known)))
}

/// The server address in a RASCONNSTATUSW, or None when it has none.
pub fn remote_endpoint(status: &[u8]) -> Option<IpAddr> {
    if status.len() < REMOTE_END_POINT_OFFSET + 4 + 16 {
        return None;
    }
    let kind = i32::from_le_bytes(status[REMOTE_END_POINT_OFFSET..REMOTE_END_POINT_OFFSET + 4].try_into().unwrap());
    let address = &status[REMOTE_END_POINT_OFFSET + 4..REMOTE_END_POINT_OFFSET + 4 + 16];
    let server = match kind {
        END_POINT_IPV4 => IpAddr::V4(Ipv4Addr::new(address[0], address[1], address[2], address[3])),
        END_POINT_IPV6 => {
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&address[..16]);
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => return None,
    };
    if server.is_unspecified() {
        None
    } else {
        Some(server)
    }
}

#[link(name = "rasapi32")]
extern "system" {
    fn RasEnumConnectionsW(connections: *mut u8, bytes: *mut i32, count: *mut i32) -> i32;
    fn RasGetConnectStatusW(connection: isize, status: *mut u8) -> i32;
}

/// Every live RAS connection's server address. Err when RAS can't list them.
pub fn read() -> Result<Vec<IpAddr>, i32> {
    if cfg!(target_pointer_width = "32") {
        return Ok(Vec::new());
    }
    let mut capacity = 4usize;
    loop {
        let mut connections = vec![0u8; capacity * RAS_CONN_SIZE];
        connections[0..4].copy_from_slice(&(RAS_CONN_SIZE as i32).to_le_bytes());
        let mut bytes = connections.len() as i32;
        let mut count: i32 = 0;
        let error = unsafe { RasEnumConnectionsW(connections.as_mut_ptr(), &mut bytes, &mut count) };
        if error == ERROR_BUFFER_TOO_SMALL && bytes as usize > connections.len() {
            capacity = bytes as usize / RAS_CONN_SIZE + 1;
            continue;
        }
        if error != 0 {
            return Err(error);
        }
        let mut servers = Vec::new();
        let mut status = vec![0u8; RAS_CONN_STATUS_SIZE];
        let limit = (count.max(0) as usize).min(capacity);
        for i in 0..limit {
            let base = i * RAS_CONN_SIZE;
            let handle = i64::from_le_bytes(
                connections[base + HANDLE_OFFSET..base + HANDLE_OFFSET + 8]
                    .try_into()
                    .unwrap(),
            ) as isize;
            status.fill(0);
            status[0..4].copy_from_slice(&(RAS_CONN_STATUS_SIZE as i32).to_le_bytes());
            let ok = unsafe { RasGetConnectStatusW(handle, status.as_mut_ptr()) };
            if ok == 0 {
                if let Some(server) = remote_endpoint(&status) {
                    servers.push(server);
                }
            }
        }
        return Ok(servers);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_endpoint_reads_server_out_of_status() {
        let mut status = vec![0u8; RAS_CONN_STATUS_SIZE];
        assert_eq!(remote_endpoint(&status), None);
        let ras: IpAddr = "198.51.100.20".parse().unwrap();
        status[584..588].copy_from_slice(&1i32.to_le_bytes());
        if let IpAddr::V4(v4) = ras {
            status[588..592].copy_from_slice(&v4.octets());
        }
        assert_eq!(remote_endpoint(&status), Some(ras));

        let v6: IpAddr = "2001:db8::20".parse().unwrap();
        status[584..588].copy_from_slice(&2i32.to_le_bytes());
        if let IpAddr::V6(v6) = v6 {
            status[588..604].copy_from_slice(&v6.octets());
        }
        assert_eq!(remote_endpoint(&status), Some(v6));

        status[588..604].fill(0);
        assert_eq!(remote_endpoint(&status), None);
    }

    #[test]
    fn hosted_in_checks_known_services() {
        assert!(hosted_in(Some(&["BITS".into(), "SstpSvc".into()])));
        assert!(hosted_in(Some(&["rasman".into()])));
        assert!(!hosted_in(Some(&["BITS".into()])));
        assert!(!hosted_in(None));
    }

    #[test]
    fn real_ras_read_does_not_panic() {
        if let Ok(servers) = read() {
            assert!(servers.iter().all(|s| !s.is_unspecified()));
        }
    }
}
