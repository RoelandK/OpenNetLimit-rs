//! Reads every TCP and UDP socket with its owning process from the IP Helper tables.

use crate::sys;
use onl_core::models::TransportProtocol;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A local socket from the OS connection tables and the process that owns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenSocket {
    pub protocol: TransportProtocol,
    pub local_address: IpAddr,
    pub local_port: u16,
    pub process_id: u32,
}

const AF_INET: i32 = 2;
const AF_INET6: i32 = 23;
const TCP_TABLE_OWNER_PID_ALL: i32 = 5;
const UDP_TABLE_OWNER_PID: i32 = 1;
const NO_ERROR: u32 = 0;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

const TCP4_ROW_SIZE: usize = 24;
const TCP6_ROW_SIZE: usize = 56;
const UDP4_ROW_SIZE: usize = 12;
const UDP6_ROW_SIZE: usize = 28;

pub fn read() -> Result<Vec<OpenSocket>, String> {
    let mut sockets = Vec::new();
    read_tcp(AF_INET, &mut sockets)?;
    read_tcp(AF_INET6, &mut sockets)?;
    read_udp(AF_INET, &mut sockets)?;
    read_udp(AF_INET6, &mut sockets)?;
    Ok(sockets)
}

fn fetch(mut call: impl FnMut(*mut u8, &mut u32) -> u32) -> Result<Vec<u8>, String> {
    let mut size: u32 = 0;
    let mut buffer: Option<Vec<u8>> = None;
    for _ in 0..5 {
        let mut current_size = size;
        let (ptr, len) = match buffer.as_mut() {
            Some(buf) => (buf.as_mut_ptr(), buf.len() as u32),
            None => (std::ptr::null_mut(), 0),
        };
        let _ = len;
        let result = call(ptr, &mut current_size);
        size = current_size;
        if result == NO_ERROR {
            if let Some(buf) = buffer {
                return Ok(buf);
            }
        }
        if result != ERROR_INSUFFICIENT_BUFFER && result != NO_ERROR {
            return Err(format!("Reading the socket table failed (Windows error {result})."));
        }
        buffer = Some(vec![0u8; size as usize + 1024]);
        size = buffer.as_ref().map(|b| b.len() as u32).unwrap_or(0);
    }
    Err("The socket table kept growing while it was being read.".to_string())
}

fn read_tcp(family: i32, sockets: &mut Vec<OpenSocket>) -> Result<(), String> {
    let table = fetch(|buffer, size| unsafe {
        sys::GetExtendedTcpTable(buffer, size, 0, family, TCP_TABLE_OWNER_PID_ALL, 0)
    })?;
    let (row_size, reader): (usize, fn(&[u8]) -> OpenSocket) = if family == AF_INET {
        (
            TCP4_ROW_SIZE,
            |row| OpenSocket {
                protocol: TransportProtocol::Tcp,
                local_address: IpAddr::V4(Ipv4Addr::new(row[4], row[5], row[6], row[7])),
                local_port: port(&row[8..12]),
                process_id: dword(&row[20..24]),
            },
        )
    } else {
        (
            TCP6_ROW_SIZE,
            |row| OpenSocket {
                protocol: TransportProtocol::Tcp,
                local_address: address6(&row[0..16]),
                local_port: port(&row[20..24]),
                process_id: dword(&row[52..56]),
            },
        )
    };
    parse_rows(&table, row_size, sockets, reader);
    Ok(())
}

fn read_udp(family: i32, sockets: &mut Vec<OpenSocket>) -> Result<(), String> {
    let table = fetch(|buffer, size| unsafe {
        sys::GetExtendedUdpTable(buffer, size, 0, family, UDP_TABLE_OWNER_PID, 0)
    })?;
    let (row_size, reader): (usize, fn(&[u8]) -> OpenSocket) = if family == AF_INET {
        (
            UDP4_ROW_SIZE,
            |row| OpenSocket {
                protocol: TransportProtocol::Udp,
                local_address: IpAddr::V4(Ipv4Addr::new(row[0], row[1], row[2], row[3])),
                local_port: port(&row[4..8]),
                process_id: dword(&row[8..12]),
            },
        )
    } else {
        (
            UDP6_ROW_SIZE,
            |row| OpenSocket {
                protocol: TransportProtocol::Udp,
                local_address: address6(&row[0..16]),
                local_port: port(&row[20..24]),
                process_id: dword(&row[24..28]),
            },
        )
    };
    parse_rows(&table, row_size, sockets, reader);
    Ok(())
}

fn parse_rows(table: &[u8], row_size: usize, sockets: &mut Vec<OpenSocket>, read: fn(&[u8]) -> OpenSocket) {
    if table.len() < 4 {
        return;
    }
    let count = dword(&table[0..4]) as usize;
    for i in 0..count {
        let start = 4 + i * row_size;
        let Some(row) = table.get(start..start + row_size) else { break };
        let socket = read(row);
        if socket.process_id != 0 {
            sockets.push(socket);
        }
    }
}

fn dword(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Ports sit in network byte order in the low two bytes of the DWORD.
fn port(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

/// The scope id is left off on purpose: addresses read from packet headers carry none.
fn address6(bytes: &[u8]) -> IpAddr {
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&bytes[..16]);
    IpAddr::V6(Ipv6Addr::from(octets))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_some_sockets_on_this_pc() {
        let sockets = read().expect("socket tables");
        assert!(!sockets.is_empty());
        for socket in &sockets {
            assert_ne!(socket.process_id, 0);
        }
        // Our own test process almost certainly has no sockets, so just check entries are sane.
        assert!(sockets.iter().all(|s| !s.local_address.is_unspecified() || s.local_port > 0));
    }

    #[test]
    fn parses_rows_and_ports_in_network_order() {
        // One TCP4 row: state 2, 127.0.0.1:443, remote 0, pid 1234.
        let mut table = Vec::new();
        table.extend_from_slice(&1u32.to_le_bytes());
        let mut row = [0u8; TCP4_ROW_SIZE];
        row[0] = 2;
        row[4..8].copy_from_slice(&[127, 0, 0, 1]);
        row[8..12].copy_from_slice(&[0x01, 0xBB, 0, 0]); // 443 in network order
        row[20..24].copy_from_slice(&1234u32.to_le_bytes());
        table.extend_from_slice(&row);
        let mut sockets = Vec::new();
        parse_rows(&table, TCP4_ROW_SIZE, &mut sockets, |row| OpenSocket {
            protocol: TransportProtocol::Tcp,
            local_address: IpAddr::V4(Ipv4Addr::new(row[4], row[5], row[6], row[7])),
            local_port: port(&row[8..12]),
            process_id: dword(&row[20..24]),
        });
        assert_eq!(sockets.len(), 1);
        assert_eq!(sockets[0].local_port, 443);
        assert_eq!(sockets[0].process_id, 1234);
        assert_eq!(sockets[0].local_address, IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
}
