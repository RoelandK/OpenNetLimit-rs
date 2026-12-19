//! Unloads the shared `WinDivert` driver for a pause. Kernel anti-cheats refuse to start a game
//! while a packet-interception driver is loaded, even one no program is using, and WinDivert
//! stays loaded after its last handle closes until something stops it.

use super::cancel_token::{CancelToken, CancelledError};
use super::driver_preflight::{sleep_interruptible, SleepFn};
use super::windivert_driver_service::{DriverService, DriverServiceError, DriverServiceState};
use crate::monitoring::held_process;
use crate::sys::{self, Handle};
use chrono::{DateTime, Utc};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// How long the stop is watched.
pub const UNLOAD_LIMIT: Duration = Duration::from_secs(2);
const POLL_INTERVAL: Duration = Duration::from_millis(100);
const ERROR_INVALID_PARAMETER: u32 = 87;

/// A program with WinDivert loaded, told apart from a later one by the same name (or a later one
/// given the same process ID) by when it started. `process_id` 0 means it's known by name alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverHolder {
    pub process_id: u32,
    pub started_at_utc: Option<DateTime<Utc>>,
    pub name: String,
}

pub type HoldersFn = Arc<dyn Fn() -> Result<Vec<DriverHolder>, DriverServiceError> + Send + Sync>;
pub type IsRunningFn = Arc<dyn Fn(&DriverHolder) -> bool + Send + Sync>;
pub type ProgramNamesFn = Arc<dyn Fn() -> Result<Vec<String>, DriverServiceError> + Send + Sync>;

/// What `why_loaded` reports: None when unloaded, or why it's loaded and what to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WhyLoaded {
    pub reason: Option<String>,
    pub stop_pending: bool,
    pub holders: Vec<DriverHolder>,
}

pub struct DriverUnloader {
    service: Arc<dyn DriverService>,
    sleep: SleepFn,
    holders: HoldersFn,
    is_running: IsRunningFn,
}

impl DriverUnloader {
    pub fn new(service: Arc<dyn DriverService>) -> Self {
        Self::with_holders(
            service,
            Arc::new(sleep_interruptible),
            Arc::new(holders_of_windivert),
            Arc::new(is_still_running),
        )
    }

    pub fn with_holders(
        service: Arc<dyn DriverService>,
        sleep: SleepFn,
        holders: HoldersFn,
        is_running: IsRunningFn,
    ) -> Self {
        Self {
            service,
            sleep,
            holders,
            is_running,
        }
    }

    /// Lists holders by program name alone (process_id 0, `started_at_utc` None), for tests.
    pub fn with_program_names(service: Arc<dyn DriverService>, sleep: SleepFn, names: ProgramNamesFn) -> Self {
        Self::with_holders(
            service,
            sleep,
            Arc::new(move || {
                names().map(|list| {
                    list.into_iter()
                        .map(|name| DriverHolder {
                            process_id: 0,
                            started_at_utc: None,
                            name,
                        })
                        .collect()
                })
            }),
            Arc::new(is_still_running),
        )
    }

    /// Stops the driver, which must no longer be open in this program, and waits for it to
    /// unload. Returns None once it's unloaded, or why it's still loaded and what to do.
    pub fn unload(&self, cancel: &CancelToken) -> Result<Option<String>, CancelledError> {
        let (state, _) = self.try_query_state();
        if Self::is_unloaded_state(state) {
            return Ok(None);
        }

        let stop_error = self.service.stop().err();
        let mut waited = Duration::ZERO;
        let (mut state, mut query_error) = self.try_query_state();
        while stop_error.is_none() && !Self::is_unloaded_state(state) && waited < UNLOAD_LIMIT {
            (self.sleep)(POLL_INTERVAL, cancel)?;
            waited += POLL_INTERVAL;
            let (next_state, next_error) = self.try_query_state();
            state = next_state;
            query_error = next_error;
        }
        if Self::is_unloaded_state(state) {
            return Ok(None);
        }

        let problem = if let Some(error) = &stop_error {
            Some(format!("Windows didn't stop it: {}", error.formatted()))
        } else {
            query_error
                .as_ref()
                .map(|error| format!("Its state couldn't be read: {}", error.formatted()))
        };
        let holders = self.safe_holders();
        let names = names_of(&holders);
        Ok(Some(Self::still_loaded(state, problem.as_deref(), &names)))
    }

    /// Whether the driver is unloaded now. A stop left pending finishes on its own.
    pub fn is_unloaded(&self) -> bool {
        Self::is_unloaded_state(self.try_query_state().0)
    }

    /// Whether a stop is waiting for another program to close the driver. One state query.
    pub fn is_stop_pending(&self) -> bool {
        self.try_query_state().0 == Some(DriverServiceState::StopPending)
    }

    /// None when the driver is unloaded, or why it's loaded and what to do. Doesn't stop it.
    pub fn why_loaded(&self) -> WhyLoaded {
        let (state, query_error) = self.try_query_state();
        let stop_pending = state == Some(DriverServiceState::StopPending);
        if Self::is_unloaded_state(state) {
            return WhyLoaded {
                reason: None,
                stop_pending: false,
                holders: Vec::new(),
            };
        }
        let holders = self.safe_holders();
        let problem = query_error
            .as_ref()
            .map(|error| format!("Its state couldn't be read: {}", error.formatted()));
        let reason = Self::still_loaded(state, problem.as_deref(), &names_of(&holders));
        WhyLoaded {
            reason: Some(reason),
            stop_pending,
            holders,
        }
    }

    /// Whether `holder` is still running: the same process ID, started at the same time. One
    /// known by name alone can't be told from a later one, so it counts as running.
    pub fn is_running(&self, holder: &DriverHolder) -> bool {
        (self.is_running)(holder)
    }

    /// What to tell the user when the driver is still loaded after a stop.
    pub fn still_loaded(state: Option<DriverServiceState>, problem: Option<&str>, programs: &[String]) -> String {
        let holders = match programs.len() {
            0 => String::new(),
            1 => format!(" {} has WinDivert loaded.", programs[0]),
            _ => format!(" These programs have WinDivert loaded: {}.", programs.join(", ")),
        };
        if let Some(problem) = problem {
            return format!(
                "The WinDivert driver may still be loaded. {problem}.{holders} Restart Windows to be sure it's unloaded."
            );
        }
        let close_what = match programs.len() {
            0 => "the other program using it (a VPN, packet capture or another limiter)".to_string(),
            1 => programs[0].clone(),
            _ => "them".to_string(),
        };
        if state == Some(DriverServiceState::StopPending) {
            format!(
                "The WinDivert driver is still loaded because another program has it open.{holders} It unloads by itself once you close {close_what}, or restart Windows."
            )
        } else {
            format!(
                "The WinDivert driver is still loaded.{holders} Close {close_what} and pause again, or restart Windows."
            )
        }
    }

    /// Whether a process with these modules loaded WinDivert, so it may hold the driver open.
    pub fn loads_win_divert<I, S>(module_paths: I) -> bool
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        module_paths.into_iter().any(|path| {
            Path::new(path.as_ref())
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.eq_ignore_ascii_case("WinDivert.dll"))
        })
    }

    fn is_unloaded_state(state: Option<DriverServiceState>) -> bool {
        matches!(state, Some(DriverServiceState::Stopped | DriverServiceState::NotInstalled))
    }

    fn try_query_state(&self) -> (Option<DriverServiceState>, Option<DriverServiceError>) {
        match self.service.query_state() {
            Ok(state) => (Some(state), None),
            Err(error) => (None, Some(error)),
        }
    }

    fn safe_holders(&self) -> Vec<DriverHolder> {
        (self.holders)().unwrap_or_default()
    }
}

fn names_of(holders: &[DriverHolder]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for holder in holders {
        if !names.iter().any(|name| name.eq_ignore_ascii_case(&holder.name)) {
            names.push(holder.name.clone());
        }
    }
    names
}

/// Whether the process `holder` names is still the one that was listed: there's a process with
/// that ID, and it started when that one did. Windows reuses process IDs, so the ID alone could
/// name a program started since.
pub fn is_still_running(holder: &DriverHolder) -> bool {
    if holder.process_id == 0 {
        return true;
    }
    match sys::open_process(sys::PROCESS_QUERY_LIMITED_INFORMATION, holder.process_id) {
        Ok(handle) => {
            let mut creation = 0i64;
            let mut exit = 0i64;
            let mut kernel = 0i64;
            let mut user = 0i64;
            let ok = unsafe { sys::GetProcessTimes(handle.raw(), &mut creation, &mut exit, &mut kernel, &mut user) };
            if ok == 0 {
                // It exited as it was read, or Windows won't say when it started.
                return true;
            }
            match holder.started_at_utc {
                Some(started) => utc_to_filetime(started) == creation,
                None => false,
            }
        }
        Err(ERROR_INVALID_PARAMETER) => false, // No process has that ID now.
        Err(_) => true,                        // Access denied: taken as still running.
    }
}

fn utc_to_filetime(value: DateTime<Utc>) -> i64 {
    let seconds = value.timestamp() + 11_644_473_600;
    seconds * 10_000_000 + (value.timestamp_subsec_nanos() / 100) as i64
}

fn filetime_to_utc(filetime: i64) -> Option<DateTime<Utc>> {
    let seconds = filetime.div_euclid(10_000_000) - 11_644_473_600;
    let nanos = (filetime.rem_euclid(10_000_000) * 100) as u32;
    DateTime::<Utc>::from_timestamp(seconds, nanos)
}

/// Other running programs with WinDivert.dll loaded, by file name, then process ID.
pub fn holders_of_windivert() -> Result<Vec<DriverHolder>, DriverServiceError> {
    let own_id = std::process::id();
    let mut holders = Vec::new();
    for (process_id, exe_name) in list_processes() {
        if process_id == own_id || process_id == 0 || process_id == 4 {
            continue;
        }
        let Ok(paths) = list_process_modules(process_id) else {
            // Protected and exited processes can't be read. They're left out of the list.
            continue;
        };
        if !DriverUnloader::loads_win_divert(paths.iter()) {
            continue;
        }
        let started_at_utc = held_process::started_at(process_id).and_then(filetime_to_utc);
        let name = if exe_name.is_empty() {
            format!("PID-{process_id}")
        } else if exe_name.to_ascii_lowercase().ends_with(".exe") {
            exe_name
        } else {
            format!("{exe_name}.exe")
        };
        holders.push(DriverHolder {
            process_id,
            started_at_utc,
            name,
        });
    }
    holders.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then(a.process_id.cmp(&b.process_id))
    });
    Ok(holders)
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> Handle;
    fn Process32FirstW(snapshot: Handle, entry: *mut u8) -> i32;
    fn Process32NextW(snapshot: Handle, entry: *mut u8) -> i32;
    fn Module32FirstW(snapshot: Handle, entry: *mut u8) -> i32;
    fn Module32NextW(snapshot: Handle, entry: *mut u8) -> i32;
}

const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
const TH32CS_SNAPMODULE: u32 = 0x0000_0008;
const TH32CS_SNAPMODULE32: u32 = 0x0000_0010;

fn list_processes() -> Vec<(u32, String)> {
    let mut result = Vec::new();
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == 0 || snapshot == sys::INVALID_HANDLE_VALUE {
        return result;
    }
    let mut entry = vec![0u8; 568];
    entry[0..4].copy_from_slice(&(568u32).to_le_bytes());
    if unsafe { Process32FirstW(snapshot, entry.as_mut_ptr()) } != 0 {
        loop {
            let pid = u32::from_le_bytes(entry[8..12].try_into().unwrap());
            let name_slice = &entry[44..44 + 260 * 2];
            let name = read_wide_string(name_slice);
            if pid != 0 {
                result.push((pid, name));
            }
            if unsafe { Process32NextW(snapshot, entry.as_mut_ptr()) } == 0 {
                break;
            }
        }
    }
    unsafe {
        sys::CloseHandle(snapshot);
    }
    result
}

fn list_process_modules(process_id: u32) -> Result<Vec<String>, DriverServiceError> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, process_id) };
    if snapshot == 0 || snapshot == sys::INVALID_HANDLE_VALUE {
        return Err(DriverServiceError::new(
            unsafe { sys::GetLastError() } as i32,
            "Could not snapshot the process modules.",
        ));
    }
    let mut paths = Vec::new();
    let mut entry = vec![0u8; 1080];
    entry[0..4].copy_from_slice(&(1080u32).to_le_bytes());
    if unsafe { Module32FirstW(snapshot, entry.as_mut_ptr()) } != 0 {
        loop {
            let path_slice = &entry[560..560 + 260 * 2];
            let path = read_wide_string(path_slice);
            if !path.is_empty() {
                paths.push(path);
            }
            if unsafe { Module32NextW(snapshot, entry.as_mut_ptr()) } == 0 {
                break;
            }
        }
    }
    unsafe {
        sys::CloseHandle(snapshot);
    }
    Ok(paths)
}

fn read_wide_string(bytes: &[u8]) -> String {
    let wide: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let end = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    String::from_utf16_lossy(&wide[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;
    use std::collections::VecDeque;

    #[derive(Default)]
    struct FakeService {
        states: Mutex<VecDeque<DriverServiceState>>,
        last: Mutex<Option<DriverServiceState>>,
        query_failure: Mutex<Option<DriverServiceError>>,
        stop_failure: Mutex<Option<DriverServiceError>>,
        stop_requests: Mutex<i32>,
    }

    impl FakeService {
        fn new(states: &[DriverServiceState]) -> Arc<Self> {
            let service = Arc::new(Self::default());
            for &state in states {
                service.states.lock().push_back(state);
            }
            service
        }
        fn stop_requests(&self) -> i32 {
            *self.stop_requests.lock()
        }
    }

    impl DriverService for FakeService {
        fn query_state(&self) -> Result<DriverServiceState, DriverServiceError> {
            if let Some(error) = self.query_failure.lock().clone() {
                return Err(error);
            }
            if let Some(state) = self.states.lock().pop_front() {
                *self.last.lock() = Some(state);
            }
            let last = *self.last.lock();
            Ok(last.unwrap_or(DriverServiceState::NotInstalled))
        }
        fn registered_image_path(&self) -> Result<Option<String>, DriverServiceError> {
            Ok(None)
        }
        fn delete_registration(&self) -> Result<(), DriverServiceError> {
            Ok(())
        }
        fn stop(&self) -> Result<(), DriverServiceError> {
            *self.stop_requests.lock() += 1;
            if let Some(error) = self.stop_failure.lock().clone() {
                return Err(error);
            }
            Ok(())
        }
    }

    struct Fixture {
        sleeps: Arc<Mutex<Vec<Duration>>>,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                sleeps: Arc::new(Mutex::new(Vec::new())),
            }
        }
        fn sleep_fn(&self) -> SleepFn {
            let sleeps = self.sleeps.clone();
            Arc::new(move |delay, cancel| {
                if cancel.is_cancelled() {
                    return Err(CancelledError);
                }
                sleeps.lock().push(delay);
                Ok(())
            })
        }
        fn unloader(&self, service: Arc<dyn DriverService>, programs: &[&str]) -> DriverUnloader {
            let names: Vec<String> = programs.iter().map(|s| s.to_string()).collect();
            let names = Arc::new(names);
            let programs_fn: ProgramNamesFn = Arc::new(move || Ok((*names).clone()));
            DriverUnloader::with_program_names(service, self.sleep_fn(), programs_fn)
        }
        fn total_slept(&self) -> Duration {
            self.sleeps.lock().iter().copied().sum()
        }
    }

    #[test]
    fn already_unloaded_sends_no_stop() {
        for state in [DriverServiceState::Stopped, DriverServiceState::NotInstalled] {
            let fix = Fixture::new();
            let service = FakeService::new(&[state]);
            let reason = fix.unloader(service.clone(), &[]).unload(&CancelToken::new()).unwrap();
            assert!(reason.is_none());
            assert_eq!(service.stop_requests(), 0);
        }
    }

    #[test]
    fn loaded_is_stopped_and_watched_until_unloaded() {
        for unloaded in [DriverServiceState::Stopped, DriverServiceState::NotInstalled] {
            let fix = Fixture::new();
            let service = FakeService::new(&[
                DriverServiceState::Running,
                DriverServiceState::Running,
                unloaded,
            ]);
            let reason = fix.unloader(service.clone(), &[]).unload(&CancelToken::new()).unwrap();
            assert!(reason.is_none());
            assert_eq!(service.stop_requests(), 1);
            assert_eq!(fix.sleeps.lock().len(), 1);
        }
    }

    #[test]
    fn held_open_by_another_program_names_it_and_says_it_unloads_by_itself() {
        let fix = Fixture::new();
        let service = FakeService::new(&[DriverServiceState::Running, DriverServiceState::StopPending]);
        let reason = fix.unloader(service, &["wireguard.exe"]).unload(&CancelToken::new()).unwrap().unwrap();
        assert!(reason.contains("wireguard.exe"));
        assert!(reason.contains("unloads by itself once you close wireguard.exe"));
        assert_eq!(fix.total_slept(), UNLOAD_LIMIT);
    }

    #[test]
    fn held_open_by_unknown_program_names_usual_suspects() {
        let fix = Fixture::new();
        let service = FakeService::new(&[DriverServiceState::Running, DriverServiceState::StopPending]);
        let reason = fix.unloader(service, &[]).unload(&CancelToken::new()).unwrap().unwrap();
        assert!(reason.contains("another program has it open"));
        assert!(reason.contains("a VPN, packet capture or another limiter"));
    }

    #[test]
    fn still_running_after_stop_says_to_close_them_and_pause_again() {
        let fix = Fixture::new();
        let service = FakeService::new(&[DriverServiceState::Running]);
        let reason = fix.unloader(service, &["a.exe", "b.exe"]).unload(&CancelToken::new()).unwrap().unwrap();
        assert!(reason.contains("These programs have WinDivert loaded: a.exe, b.exe."));
        assert!(reason.contains("Close them and pause again"));
    }

    #[test]
    fn stop_refused_and_state_unreadable_say_may_still_be_loaded() {
        let fix = Fixture::new();
        let service = FakeService::new(&[DriverServiceState::Running]);
        *service.stop_failure.lock() = Some(DriverServiceError::new(5, "Access is denied."));
        let reason = fix.unloader(service, &[]).unload(&CancelToken::new()).unwrap().unwrap();
        assert!(reason.contains("may still be loaded"));
        assert!(reason.contains("Windows error 5"));
        assert!(reason.contains("Restart Windows"));
        assert!(fix.sleeps.lock().is_empty());

        let fix = Fixture::new();
        let service = FakeService::new(&[]);
        *service.query_failure.lock() = Some(DriverServiceError::new(5, "Access is denied."));
        let reason = fix.unloader(service.clone(), &[]).unload(&CancelToken::new()).unwrap().unwrap();
        assert!(reason.contains("couldn't be read"));
        assert!(reason.contains("Windows error 5"));
        assert_eq!(service.stop_requests(), 1);
    }

    #[test]
    fn listing_failing_still_gives_the_reason() {
        let fix = Fixture::new();
        let service = FakeService::new(&[DriverServiceState::Running, DriverServiceState::StopPending]);
        let holders: HoldersFn = Arc::new(|| Err(DriverServiceError::new(5, "Access is denied.")));
        let unloader = DriverUnloader::with_holders(
            service,
            fix.sleep_fn(),
            holders,
            Arc::new(is_still_running),
        );
        let reason = unloader.unload(&CancelToken::new()).unwrap().unwrap();
        assert!(reason.contains("unloads by itself"));
    }

    #[test]
    fn cancelled_stops_watching() {
        let fix = Fixture::new();
        let service = FakeService::new(&[DriverServiceState::Running, DriverServiceState::StopPending]);
        let cancel = CancelToken::new();
        cancel.cancel();
        let error = fix.unloader(service, &[]).unload(&cancel).unwrap_err();
        assert_eq!(error, CancelledError);
    }

    #[test]
    fn is_unloaded_follows_service_state() {
        let fix = Fixture::new();
        let service = FakeService::new(&[DriverServiceState::StopPending, DriverServiceState::Stopped]);
        let unloader = fix.unloader(service, &[]);
        assert!(!unloader.is_unloaded());
        assert!(unloader.is_unloaded());
    }

    #[test]
    fn loads_win_divert_matches_dll_by_filename_only() {
        assert!(DriverUnloader::loads_win_divert([
            r"C:\Windows\System32\ntdll.dll",
            r"C:\Tools\WINDIVERT.DLL"
        ]));
        assert!(!DriverUnloader::loads_win_divert([r"C:\WinDivert.dll.bak", r"C:\WinDivert\other.dll"]));
    }

    #[test]
    fn why_loaded_says_which_programs_it_names() {
        let fix = Fixture::new();
        let service = FakeService::new(&[DriverServiceState::StopPending]);
        let started = DateTime::parse_from_rfc3339("2026-12-18T14:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let holding = vec![
            DriverHolder {
                process_id: 4242,
                started_at_utc: Some(started),
                name: "wireguard.exe".into(),
            },
            DriverHolder {
                process_id: 5150,
                started_at_utc: Some(started),
                name: "wireguard.exe".into(),
            },
        ];
        let holding_clone = holding.clone();
        let unloader = DriverUnloader::with_holders(
            service,
            fix.sleep_fn(),
            Arc::new(move || Ok(holding_clone.clone())),
            Arc::new(is_still_running),
        );
        let what = unloader.why_loaded();
        assert!(what.stop_pending);
        assert_eq!(what.holders, holding);
        let reason = what.reason.unwrap();
        assert!(reason.contains(" wireguard.exe has WinDivert loaded."));
    }

    #[test]
    fn running_processes_are_told_apart_by_id_and_start_time() {
        let pid = std::process::id();
        let started = held_process::started_at(pid).and_then(filetime_to_utc).expect("own start time");
        assert!(is_still_running(&DriverHolder {
            process_id: pid,
            started_at_utc: Some(started),
            name: "test.exe".into(),
        }));
        assert!(!is_still_running(&DriverHolder {
            process_id: pid,
            started_at_utc: Some(started - chrono::Duration::minutes(5)),
            name: "wireguard.exe".into(),
        }));
        assert!(!is_still_running(&DriverHolder {
            process_id: u32::MAX,
            started_at_utc: Some(Utc::now()),
            name: "wireguard.exe".into(),
        }));
        assert!(is_still_running(&DriverHolder {
            process_id: 0,
            started_at_utc: None,
            name: "wireguard.exe".into(),
        }));
    }
}
