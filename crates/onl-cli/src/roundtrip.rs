//! Port of `RoundTripCheck.cs` / `RoundTripText.cs`: measures how long a round trip to the
//! configured ping target takes while the line is quiet, then during a download the user starts.
//! Used by `onl pc-limit check`.

use onl_core::format_rate;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoundTripStep {
    WaitingForQuiet,
    MeasuringQuiet,
    WaitingForDownload,
    MeasuringDownload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoundTripOutcome {
    Done,
    NoAnswer,
    NeverQuiet,
    NoDownload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundTripReport {
    pub outcome: RoundTripOutcome,
    pub quiet_ms: Option<i64>,
    pub download_ms: Option<i64>,
    pub download_bytes_per_second: i64,
}

/// Automatic ping targets, tried in order when the user has not set one: Google Public DNS,
/// then Quad9.
pub const AUTO_TARGETS: [&str; 2] = onl_core::models::AUTO_PING_CANDIDATES;
pub const DOWNLOAD_RUNS: i64 = 128 * 1024;
const PINGS: i64 = 20;
const FEWEST_PINGS: i64 = 5;
const QUIET_LOOKS: i64 = 120;
const DOWNLOAD_LOOKS: i64 = 360;

pub fn step_text(step: RoundTripStep, quiet_ms: Option<i64>) -> String {
    match step {
        RoundTripStep::WaitingForQuiet => {
            "Something is downloading. Stop it, and the check goes on by itself.".to_string()
        }
        RoundTripStep::MeasuringQuiet => {
            "Measuring with the line quiet. This takes about 10 seconds.".to_string()
        }
        RoundTripStep::WaitingForDownload => format!(
            "{} ms with the line quiet. Now start a big download, and the check goes on by itself.",
            quiet_ms.unwrap_or(0)
        ),
        RoundTripStep::MeasuringDownload => {
            "Measuring during your download. This takes about 10 seconds.".to_string()
        }
    }
}

pub fn report_text(report: &RoundTripReport) -> String {
    match report.outcome {
        RoundTripOutcome::Done => format!(
            "Round trip: {} ms with the line quiet, {} ms during your download at {}.",
            report.quiet_ms.unwrap_or(0),
            report.download_ms.unwrap_or(0),
            format_rate(report.download_bytes_per_second)
        ),
        RoundTripOutcome::NoAnswer => format!(
            "Error: the ping target didn't answer. The network or a firewall may block pings."
        ),
        RoundTripOutcome::NeverQuiet => {
            "Error: downloads kept running, so there was no quiet moment to measure. Stop them and try again."
                .to_string()
        }
        RoundTripOutcome::NoDownload => format!(
            "Error: no big download ran, so there's only the {} ms with the line quiet to go by.",
            report.quiet_ms.unwrap_or(0)
        ),
    }
}

pub struct Check<'a> {
    pub ping: &'a dyn Fn() -> Option<i64>,
    pub download_speed: &'a dyn Fn() -> i64,
    pub delay: &'a mut dyn FnMut(),
}

impl<'a> Check<'a> {
    pub fn run(
        &mut self,
        step: &mut dyn FnMut(RoundTripStep, Option<i64>),
    ) -> RoundTripReport {
        if (self.download_speed)() >= DOWNLOAD_RUNS {
            step(RoundTripStep::WaitingForQuiet, None);
            if !self.wait_for(false, QUIET_LOOKS) {
                return RoundTripReport {
                    outcome: RoundTripOutcome::NeverQuiet,
                    quiet_ms: None,
                    download_ms: None,
                    download_bytes_per_second: 0,
                };
            }
        }
        step(RoundTripStep::MeasuringQuiet, None);
        let quiet = self.measure(false);
        if quiet.0 < FEWEST_PINGS {
            return RoundTripReport {
                outcome: RoundTripOutcome::NeverQuiet,
                quiet_ms: None,
                download_ms: None,
                download_bytes_per_second: 0,
            };
        }
        let Some(quiet_ms) = quiet.1 else {
            return RoundTripReport {
                outcome: RoundTripOutcome::NoAnswer,
                quiet_ms: None,
                download_ms: None,
                download_bytes_per_second: 0,
            };
        };
        step(RoundTripStep::WaitingForDownload, Some(quiet_ms));
        if !self.wait_for(true, DOWNLOAD_LOOKS) {
            return RoundTripReport {
                outcome: RoundTripOutcome::NoDownload,
                quiet_ms: Some(quiet_ms),
                download_ms: None,
                download_bytes_per_second: 0,
            };
        }
        step(RoundTripStep::MeasuringDownload, Some(quiet_ms));
        let busy = self.measure(true);
        if busy.0 < FEWEST_PINGS {
            return RoundTripReport {
                outcome: RoundTripOutcome::NoDownload,
                quiet_ms: Some(quiet_ms),
                download_ms: None,
                download_bytes_per_second: 0,
            };
        }
        let outcome = if busy.1.is_none() {
            RoundTripOutcome::NoAnswer
        } else {
            RoundTripOutcome::Done
        };
        RoundTripReport {
            outcome,
            quiet_ms: Some(quiet_ms),
            download_ms: busy.1,
            download_bytes_per_second: busy.2,
        }
    }

    fn wait_for(&mut self, downloading: bool, looks: i64) -> bool {
        for _ in 0..looks {
            if ((self.download_speed)() >= DOWNLOAD_RUNS) == downloading {
                return true;
            }
            (self.delay)();
        }
        false
    }

    fn measure(&mut self, downloading: bool) -> (i64, Option<i64>, i64) {
        let mut times: Vec<i64> = Vec::new();
        let mut sent: i64 = 0;
        let mut speeds: i64 = 0;
        for _ in 0..PINGS * 2 {
            if sent >= PINGS {
                break;
            }
            let speed = (self.download_speed)();
            if (speed >= DOWNLOAD_RUNS) == downloading {
                sent += 1;
                speeds += speed;
                if let Some(ms) = (self.ping)() {
                    times.push(ms);
                }
            }
            (self.delay)();
        }
        times.sort();
        let median = if times.is_empty() {
            None
        } else {
            Some(times[times.len() / 2])
        };
        let speed = if sent == 0 { 0 } else { speeds / sent };
        (sent, median, speed)
    }
}

/// Describes the target for messages: the fixed IP, or the automatic pair.
pub fn target_description(target: Option<IpAddr>) -> String {
    match target {
        Some(ip) => ip.to_string(),
        None => AUTO_TARGETS.join(" or "),
    }
}

/// One real ping to the configured target, or to the automatic pair in order when none is set.
pub fn ping(target: Option<IpAddr>) -> Option<i64> {
    let candidates: Vec<IpAddr> = match target {
        Some(ip) => vec![ip],
        None => AUTO_TARGETS.iter().filter_map(|text| text.parse().ok()).collect(),
    };
    candidates.into_iter().find_map(|ip| ping_ip(ip, 3000))
}

#[cfg(windows)]
fn ping_ip(address: IpAddr, timeout_ms: u32) -> Option<i64> {
    match address {
        IpAddr::V4(v4) => ping_v4(v4, timeout_ms),
        IpAddr::V6(v6) => ping_v6(v6, timeout_ms),
    }
}

#[cfg(not(windows))]
fn ping_ip(_address: IpAddr, _timeout_ms: u32) -> Option<i64> {
    None
}

#[cfg(windows)]
fn ping_v4(address: std::net::Ipv4Addr, timeout_ms: u32) -> Option<i64> {
    use std::ffi::c_void;
    #[repr(C)]
    struct IpOptionInformation {
        tos: u8,
        ttl: u8,
        flags: u8,
        options_size: u8,
        options_data: u32,
    }
    #[repr(C)]
    struct IcmpEchoReply {
        address: u32,
        status: u32,
        round_trip_time: u32,
        data_size: u16,
        reserved: u16,
        data: u32,
        options: IpOptionInformation,
    }
    #[link(name = "iphlpapi")]
    extern "system" {
        fn IcmpCreateFile() -> *mut c_void;
        fn IcmpSendEcho(
            icmp_handle: *mut c_void,
            destination_address: u32,
            request_data: *mut c_void,
            request_size: u16,
            request_options: *mut c_void,
            reply_buffer: *mut c_void,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
        fn IcmpCloseHandle(icmp_handle: *mut c_void) -> i32;
    }
    let addr = u32::from_ne_bytes(address.octets());
    let handle = unsafe { IcmpCreateFile() };
    if handle.is_null() || handle == usize::MAX as *mut c_void {
        return None;
    }
    let mut payload = [0u8; 32];
    let mut reply = [0u8; 128];
    let mut options: IpOptionInformation = unsafe { std::mem::zeroed() };
    let result = unsafe {
        IcmpSendEcho(
            handle,
            addr,
            payload.as_mut_ptr() as *mut c_void,
            payload.len() as u16,
            &mut options as *mut IpOptionInformation as *mut c_void,
            reply.as_mut_ptr() as *mut c_void,
            reply.len() as u32,
            timeout_ms,
        )
    };
    unsafe {
        IcmpCloseHandle(handle);
    }
    if result == 0 {
        return None;
    }
    let reply = unsafe { &*(reply.as_ptr() as *const IcmpEchoReply) };
    if reply.status == 0 {
        Some(reply.round_trip_time as i64)
    } else {
        None
    }
}

#[cfg(windows)]
fn ping_v6(address: std::net::Ipv6Addr, timeout_ms: u32) -> Option<i64> {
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
    let source = SockAddrIn6 { family: 23, port: 0, flowinfo: 0, address: [0u8; 16], scope_id: 0 };
    let destination = SockAddrIn6 { family: 23, port: 0, flowinfo: 0, address: address.octets(), scope_id: 0 };
    let payload = [0u8; 32];
    let mut reply = [0u8; 160];
    let handle = unsafe { Icmp6CreateFile() };
    if handle.is_null() || handle == usize::MAX as *mut c_void {
        return None;
    }
    let result = unsafe {
        Icmp6SendEcho2(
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
            timeout_ms,
        )
    };
    unsafe {
        IcmpCloseHandle(handle);
    }
    if result == 0 {
        return None;
    }
    let reply = unsafe { &*(reply.as_ptr() as *const IcmpV6EchoReply) };
    if reply.status == 0 {
        Some(reply.round_trip_time as i64)
    } else {
        None
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn texts_match_upstream() {
        assert!(step_text(RoundTripStep::WaitingForQuiet, None).starts_with("Something is downloading."));
        assert_eq!(
            step_text(RoundTripStep::WaitingForDownload, Some(12)),
            "12 ms with the line quiet. Now start a big download, and the check goes on by itself."
        );
        let done = RoundTripReport {
            outcome: RoundTripOutcome::Done,
            quiet_ms: Some(12),
            download_ms: Some(180),
            download_bytes_per_second: 5_000_000,
        };
        assert_eq!(
            report_text(&done),
            "Round trip: 12 ms with the line quiet, 180 ms during your download at 4.8 MB/s."
        );
        let no = RoundTripReport {
            outcome: RoundTripOutcome::NoAnswer,
            quiet_ms: None,
            download_ms: None,
            download_bytes_per_second: 0,
        };
        assert_eq!(
            report_text(&no),
            "Error: the ping target didn't answer. The network or a firewall may block pings."
        );
        let nd = RoundTripReport {
            outcome: RoundTripOutcome::NoDownload,
            quiet_ms: Some(9),
            download_ms: None,
            download_bytes_per_second: 0,
        };
        assert_eq!(
            report_text(&nd),
            "Error: no big download ran, so there's only the 9 ms with the line quiet to go by."
        );
    }

    #[test]
    fn completes_when_a_download_starts_after_quiet_measure() {
        let phase = Cell::new(0);
        let delays = Cell::new(0);
        let download_speed = || match phase.get() {
            0 => 0,
            1 => 1_000_000,
            _ => 0,
        };
        let ping = || Some(if phase.get() == 1 { 180 } else { 12 });
        let mut delay = || {
            delays.set(delays.get() + 1);
            // The quiet measure takes 20 delays; start the download while waiting for it.
            if delays.get() == 25 {
                phase.set(1);
            }
        };
        let mut steps = Vec::new();
        let mut check = Check {
            ping: &ping,
            download_speed: &download_speed,
            delay: &mut delay,
        };
        let report = check.run(&mut |step, quiet| steps.push((step, quiet)));
        assert_eq!(report.outcome, RoundTripOutcome::Done);
        assert_eq!(report.quiet_ms, Some(12));
        assert_eq!(report.download_ms, Some(180));
        assert_eq!(report.download_bytes_per_second, 1_000_000);
        assert_eq!(
            steps,
            vec![
                (RoundTripStep::MeasuringQuiet, None),
                (RoundTripStep::WaitingForDownload, Some(12)),
                (RoundTripStep::MeasuringDownload, Some(12)),
            ]
        );
    }

    #[test]
    fn reports_no_answer_when_pings_fail() {
        let download_speed = || 0;
        let ping = || None;
        let mut delay = || {};
        let mut check = Check {
            ping: &ping,
            download_speed: &download_speed,
            delay: &mut delay,
        };
        let report = check.run(&mut |_, _| {});
        assert_eq!(report.outcome, RoundTripOutcome::NoAnswer);
    }
}
