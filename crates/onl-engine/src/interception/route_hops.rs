//! Where each interface's routes lead, from the routing table: the next hops they go through,
//! its gateways among them, and each host it has a route of its own to.

use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// `MIB_IPFORWARD_TABLE2` and `MIB_IPFORWARD_ROW2` as netioapi.h lays them out: the rows start
/// at byte 8, 104 bytes each, with the interface's index at byte 8, the destination (a
/// SOCKADDR_INET) at 12 with its prefix length at 40, and the next hop at 44.
pub const ROW_SIZE: usize = 104;
const ROWS_OFFSET: usize = 8;
const INDEX_OFFSET: usize = 8;
const DESTINATION_OFFSET: usize = 12;
const PREFIX_LENGTH_OFFSET: usize = 40;
const NEXT_HOP_OFFSET: usize = 44;
const SOCK_ADDR_SIZE: usize = 28;

const AF_UNSPEC: u16 = 0;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;

#[link(name = "iphlpapi")]
extern "system" {
    fn GetIpForwardTable2(family: u16, table: *mut *mut c_void) -> u32;
    fn FreeMibTable(memory: *mut c_void);
}

/// Every interface's hops in both families, by its index.
pub fn read() -> Result<HashMap<u32, Vec<IpAddr>>, u32> {
    let mut table: *mut c_void = std::ptr::null_mut();
    let error = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) };
    if error != 0 {
        return Err(error);
    }
    if table.is_null() {
        return Ok(HashMap::new());
    }
    struct TableGuard(*mut c_void);
    impl Drop for TableGuard {
        fn drop(&mut self) {
            unsafe { FreeMibTable(self.0) };
        }
    }
    let _guard = TableGuard(table);
    let count = unsafe { std::ptr::read_unaligned(table as *const i32) }.max(0) as usize;
    let rows_ptr = unsafe { (table as *const u8).add(ROWS_OFFSET) };
    let mut hops = HashMap::new();
    for i in 0..count {
        let row_ptr = unsafe { rows_ptr.add(i * ROW_SIZE) };
        let row = unsafe { std::slice::from_raw_parts(row_ptr, ROW_SIZE) };
        add_row(row, &mut hops);
    }
    Ok(hops)
}

/// Adds a route's next hop, and its destination when that's a single host, to its interface's hops.
pub fn add_row(row: &[u8], hops: &mut HashMap<u32, Vec<IpAddr>>) {
    if row.len() < ROW_SIZE {
        return;
    }
    let index = u32::from_le_bytes(row[INDEX_OFFSET..INDEX_OFFSET + 4].try_into().unwrap());
    if let Some(destination) = address_in(&row[DESTINATION_OFFSET..DESTINATION_OFFSET + SOCK_ADDR_SIZE]) {
        let full = match destination {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if row[PREFIX_LENGTH_OFFSET] == full {
            add_to(hops, index, destination);
        }
    }
    if let Some(next_hop) = address_in(&row[NEXT_HOP_OFFSET..NEXT_HOP_OFFSET + SOCK_ADDR_SIZE]) {
        add_to(hops, index, next_hop);
    }
}

fn add_to(hops: &mut HashMap<u32, Vec<IpAddr>>, index: u32, address: IpAddr) {
    let list = hops.entry(index).or_default();
    if !list.contains(&address) {
        list.push(address);
    }
}

/// The address in a SOCKADDR_INET. None for none, the unspecified one, or the broadcast every
/// interface routes.
fn address_in(sock_addr: &[u8]) -> Option<IpAddr> {
    let family = u16::from_le_bytes([sock_addr[0], sock_addr[1]]);
    let address = match family {
        AF_INET => IpAddr::V4(Ipv4Addr::new(sock_addr[4], sock_addr[5], sock_addr[6], sock_addr[7])),
        AF_INET6 => {
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&sock_addr[8..24]);
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => return None,
    };
    if address.is_unspecified() || address == IpAddr::V4(Ipv4Addr::BROADCAST) {
        return None;
    }
    Some(address)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sock_addr(address: IpAddr) -> [u8; 28] {
        let mut out = [0u8; 28];
        match address {
            IpAddr::V4(v4) => {
                out[0..2].copy_from_slice(&2u16.to_le_bytes());
                out[4..8].copy_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out[0..2].copy_from_slice(&23u16.to_le_bytes());
                out[8..24].copy_from_slice(&v6.octets());
            }
        }
        out
    }

    fn route(index: u32, destination: IpAddr, prefix_length: u8, next_hop: IpAddr) -> [u8; ROW_SIZE] {
        let mut row = [0u8; ROW_SIZE];
        row[8..12].copy_from_slice(&index.to_le_bytes());
        row[12..40].copy_from_slice(&sock_addr(destination));
        row[40] = prefix_length;
        row[44..72].copy_from_slice(&sock_addr(next_hop));
        row
    }

    #[test]
    fn reads_each_routes_gateway_and_the_host_it_goes_to_alone() {
        let server: IpAddr = "203.0.113.9".parse().unwrap();
        let other: IpAddr = "203.0.113.77".parse().unwrap();
        let mut hops = HashMap::new();
        add_row(&route(50, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0, server), &mut hops);
        add_row(&route(50, other, 32, IpAddr::V4(Ipv4Addr::UNSPECIFIED)), &mut hops);
        add_row(&route(50, "10.8.0.0".parse().unwrap(), 24, IpAddr::V4(Ipv4Addr::UNSPECIFIED)), &mut hops);
        add_row(&route(50, IpAddr::V4(Ipv4Addr::BROADCAST), 32, IpAddr::V4(Ipv4Addr::UNSPECIFIED)), &mut hops);
        add_row(&route(51, IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0, "fd00:8::1".parse().unwrap()), &mut hops);
        add_row(&route(51, "2001:db8::9".parse().unwrap(), 128, IpAddr::V6(Ipv6Addr::UNSPECIFIED)), &mut hops);
        add_row(&route(51, "fd00:8::".parse().unwrap(), 64, IpAddr::V6(Ipv6Addr::UNSPECIFIED)), &mut hops);
        add_row(&route(50, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0, server), &mut hops);

        assert_eq!(hops[&50], vec![server, other]);
        assert_eq!(hops[&51], vec!["fd00:8::1".parse::<IpAddr>().unwrap(), "2001:db8::9".parse::<IpAddr>().unwrap()]);
    }
}
