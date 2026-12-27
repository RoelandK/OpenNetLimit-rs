//! Port of `RoundTripCheck.cs` / `RoundTripText.cs`: measures how long a round trip to 1.1.1.1
//! takes while the line is quiet, then during a download the user starts. Used by
//! `onl pc-limit check`.

use onl_core::format_rate;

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

/// Cloudflare's public DNS server, which answers from a place near most lines.
pub const SERVER: &str = "1.1.1.1";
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
            "Error: {SERVER} didn't answer. The network or a firewall may block pings."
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

/// One real ping to 1.1.1.1.
pub fn ping_server() -> Option<i64> {
    #[cfg(windows)]
    {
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
        #[link(name = "ws2_32")]
        extern "system" {
            fn inet_addr(cp: *const u8) -> u32;
        }
        let addr = unsafe { inet_addr(b"1.1.1.1\0".as_ptr()) };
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
                3000,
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
    #[cfg(not(windows))]
    {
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
            "Error: 1.1.1.1 didn't answer. The network or a firewall may block pings."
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
