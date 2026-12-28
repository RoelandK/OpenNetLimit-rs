//! ICMP echo to a chosen address (IPv4 or IPv6), plus the shared ping target state used by the
//! latency monitor, follow-line PC limits and the CLI check.

use onl_core::models::{QualitySettings, AUTO_PING_CANDIDATES};
use parking_lot::RwLock;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// One ICMP echo, returning the round-trip time in milliseconds when a reply arrives.
pub fn ping(address: IpAddr, timeout: Duration) -> Option<i64> {
    match address {
        IpAddr::V4(v4) => ping_v4(v4, timeout),
        IpAddr::V6(v6) => ping_v6(v6, timeout),
    }
}

/// The shared ping target: `None` means automatic (8.8.8.8, then 9.9.9.9), otherwise the user's
/// single address. It remembers the target that answered last so the UI can show it.
#[derive(Clone, Default)]
pub struct PingTargetState {
    override_ip: Arc<RwLock<Option<IpAddr>>>,
    last_used: Arc<RwLock<Option<IpAddr>>>,
}

impl PingTargetState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_override(&self, ip: Option<IpAddr>) {
        *self.override_ip.write() = ip;
        *self.last_used.write() = None;
    }

    pub fn apply_settings(&self, settings: &QualitySettings) {
        self.set_override(settings.ping_target_ip());
    }

    pub fn override_ip(&self) -> Option<IpAddr> {
        *self.override_ip.read()
    }

    pub fn last_used(&self) -> Option<IpAddr> {
        *self.last_used.read()
    }

    /// What the target is set to: the fixed IP, or "8.8.8.8 or 9.9.9.9" when automatic.
    pub fn configured_display(&self) -> String {
        match self.override_ip() {
            Some(ip) => ip.to_string(),
            None => AUTO_PING_CANDIDATES.join(" or "),
        }
    }

    /// The target shown in status: the last one used, else the fixed one, else the auto list.
    pub fn display(&self) -> String {
        match self.last_used().or_else(|| self.override_ip()) {
            Some(ip) => ip.to_string(),
            None => AUTO_PING_CANDIDATES.join(" or "),
        }
    }

    /// Pings the configured target (or automatic candidates in order) and returns the address
    /// tried and the reply time, `None` when nothing answered.
    pub fn ping(&self, timeout: Duration) -> (Option<IpAddr>, Option<i64>) {
        let candidates: Vec<IpAddr> = match self.override_ip() {
            Some(ip) => vec![ip],
            None => AUTO_PING_CANDIDATES
                .iter()
                .filter_map(|text| text.parse().ok())
                .collect(),
        };
        let mut last = None;
        for ip in candidates {
            last = Some(ip);
            if let Some(ms) = ping(ip, timeout) {
                *self.last_used.write() = Some(ip);
                return (Some(ip), Some(ms));
            }
        }
        (last, None)
    }
}

#[cfg(windows)]
fn ping_v4(address: std::net::Ipv4Addr, timeout: Duration) -> Option<i64> {
    use std::ffi::c_void;
    #[link(name = "iphlpapi")]
    extern "system" {
        fn IcmpCreateFile() -> *mut c_void;
        fn IcmpCloseHandle(handle: *mut c_void) -> i32;
        fn IcmpSendEcho(
            handle: *mut c_void,
            destination: u32,
            request_data: *const c_void,
            request_size: u16,
            request_options: *mut c_void,
            reply_buffer: *mut c_void,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
    }
    let destination = u32::from_ne_bytes(address.octets());
    let payload = [0u8; 32];
    let mut reply = [0u8; 128];
    // SAFETY: buffers live for the call; the handle is closed before returning.
    unsafe {
        let handle = IcmpCreateFile();
        if handle.is_null() || handle as usize == usize::MAX {
            return None;
        }
        let replied = IcmpSendEcho(
            handle,
            destination,
            payload.as_ptr() as *const c_void,
            payload.len() as u16,
            std::ptr::null_mut(),
            reply.as_mut_ptr() as *mut c_void,
            reply.len() as u32,
            timeout.as_millis().min(u32::MAX as u128) as u32,
        );
        IcmpCloseHandle(handle);
        if replied == 0 {
            return None;
        }
        let status = u32::from_ne_bytes(reply[0..4].try_into().ok()?);
        if status != 0 {
            return None;
        }
        let rtt = u32::from_ne_bytes(reply[8..12].try_into().ok()?);
        Some(rtt as i64)
    }
}

#[cfg(windows)]
fn ping_v6(address: std::net::Ipv6Addr, timeout: Duration) -> Option<i64> {
    use std::ffi::c_void;
    use std::sync::OnceLock;

    #[repr(C)]
    struct WsaData {
        version: u16,
        high_version: u16,
        max_sockets: u16,
        max_udp: u16,
        vendor: *mut u8,
        description: [u8; 257],
        status: [u8; 129],
    }

    #[repr(C)]
    struct SockAddrIn6 {
        family: u16,
        port: u16,
        flowinfo: u32,
        address: [u8; 16],
        scope_id: u32,
    }

    #[repr(C)]
    struct Ipv6AddressEx {
        port: u16,
        flowinfo: u32,
        family: u16,
        address: [u16; 8],
        scope_id: u32,
    }

    #[repr(C)]
    struct IcmpV6EchoReply {
        address: Ipv6AddressEx,
        status: u32,
        round_trip_time: u32,
    }

    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAStartup(version: u16, data: *mut WsaData) -> i32;
    }
    #[link(name = "iphlpapi")]
    extern "system" {
        fn Icmp6CreateFile() -> *mut c_void;
        fn Icmp6SendEcho2(
            handle: *mut c_void,
            event: *mut c_void,
            apc_routine: *mut c_void,
            apc_context: *mut c_void,
            source_address: *mut SockAddrIn6,
            destination_address: *mut SockAddrIn6,
            request_data: *const c_void,
            request_size: u16,
            request_options: *mut c_void,
            reply_buffer: *mut c_void,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
        fn IcmpCloseHandle(handle: *mut c_void) -> i32;
    }

    static WSA: OnceLock<bool> = OnceLock::new();
    let _ = WSA.get_or_init(|| unsafe {
        let mut data = WsaData {
            version: 0,
            high_version: 0,
            max_sockets: 0,
            max_udp: 0,
            vendor: std::ptr::null_mut(),
            description: [0u8; 257],
            status: [0u8; 129],
        };
        WSAStartup(0x0202, &mut data) == 0
    });

    let source = SockAddrIn6 {
        family: 23, // AF_INET6
        port: 0,
        flowinfo: 0,
        address: [0u8; 16],
        scope_id: 0,
    };
    let destination = SockAddrIn6 {
        family: 23,
        port: 0,
        flowinfo: 0,
        address: address.octets(),
        scope_id: 0,
    };
    let payload = [0u8; 32];
    let mut reply = [0u8; 160];
    // SAFETY: sockaddr and reply buffers live for the call; the handle is closed before returning.
    unsafe {
        let handle = Icmp6CreateFile();
        if handle.is_null() || handle as usize == usize::MAX {
            return None;
        }
        let replied = Icmp6SendEcho2(
            handle,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &source as *const SockAddrIn6 as *mut SockAddrIn6,
            &destination as *const SockAddrIn6 as *mut SockAddrIn6,
            payload.as_ptr() as *const c_void,
            payload.len() as u16,
            std::ptr::null_mut(),
            reply.as_mut_ptr() as *mut c_void,
            reply.len() as u32,
            timeout.as_millis().min(u32::MAX as u128) as u32,
        );
        IcmpCloseHandle(handle);
        if replied == 0 {
            return None;
        }
        let reply = &*(reply.as_ptr() as *const IcmpV6EchoReply);
        if reply.status != 0 {
            return None;
        }
        Some(reply.round_trip_time as i64)
    }
}

#[cfg(not(windows))]
fn ping_v4(_address: std::net::Ipv4Addr, _timeout: Duration) -> Option<i64> {
    None
}

#[cfg(not(windows))]
fn ping_v6(_address: std::net::Ipv6Addr, _timeout: Duration) -> Option<i64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_state_starts_automatic_and_keeps_an_override() {
        let state = PingTargetState::new();
        assert_eq!(state.override_ip(), None);
        assert_eq!(state.configured_display(), "8.8.8.8 or 9.9.9.9");
        state.set_override(Some("2606:4700:4700::1111".parse().unwrap()));
        assert_eq!(state.configured_display(), "2606:4700:4700::1111");
        assert_eq!(state.last_used(), None, "a new override forgets the old last-used target");
        state.apply_settings(&QualitySettings::default());
        assert_eq!(state.override_ip(), None);
        assert_eq!(state.configured_display(), "8.8.8.8 or 9.9.9.9");
    }
}
