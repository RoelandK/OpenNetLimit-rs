//! Checks the shared `WinDivert` driver service around the engine's first open.
//!
//! Another WinDivert program can be loading the driver at the same moment (a handle opened while
//! the driver is still starting crashes Windows, basil00/WinDivert#408), or can have left a
//! registration that points at a folder it deleted, which fails every open with error 2 or 3.

use super::cancel_token::{CancelToken, CancelledError};
use super::windivert_driver_service::{
    DriverService, DriverServiceError, DriverServiceState, ERROR_SERVICE_MARKED_FOR_DELETE,
};
use super::windivert_open_exception::WinDivertOpenException;
use crate::sys::{self, Handle};
use std::any::Any;
use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// How long a start or stop that's under way is waited on.
pub const PENDING_LIMIT: Duration = Duration::from_secs(10);
/// The service manager reports a kernel driver as StartPending while its DriverEntry runs.
const POLL_INTERVAL: Duration = Duration::from_millis(50);
/// WinDivert.dll holds this named mutex while it registers and starts the driver.
pub const INSTALL_MUTEX_NAME: &str = "WinDivertDriverInstallMutex";
const INSTALL_LOCK_LIMIT_MS: u32 = 5_000;

pub type SleepFn = Arc<dyn Fn(Duration, &CancelToken) -> Result<(), CancelledError> + Send + Sync>;
pub type FileExistsFn = Arc<dyn Fn(&str) -> bool + Send + Sync>;
pub type InstallLockFn = Arc<dyn Fn() -> Option<Box<dyn Any + Send>> + Send + Sync>;

/// What to tell the user when the open failed again after a dead registration was dealt with.
pub fn after_failed_retry(diagnosis: &MissingFileDiagnosis, native_error_code: i32) -> String {
    if native_error_code == ERROR_SERVICE_MARKED_FOR_DELETE {
        format!(
            "{} Windows hasn't finished removing it because a program still has it open, often the Services window. Close that program or restart Windows, then restart OpenNetLimit-RS.",
            diagnosis.reason
        )
    } else {
        format!("{} Opening the driver still failed after that.", diagnosis.reason)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingFileDiagnosis {
    pub retry_open: bool,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreflightError {
    Cancelled,
    StillStarting(String),
}

impl fmt::Display for PreflightError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PreflightError::Cancelled => f.write_str("The operation was cancelled."),
            PreflightError::StillStarting(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for PreflightError {}

/// Checks the shared driver service before opening WinDivert.
pub struct DriverPreflight {
    service: Arc<dyn DriverService>,
    sleep: SleepFn,
    file_exists: FileExistsFn,
    lock_install: InstallLockFn,
}

impl DriverPreflight {
    pub fn new(service: Arc<dyn DriverService>) -> Self {
        Self::with_deps(
            service,
            Arc::new(sleep_interruptible),
            Arc::new(|path| Path::new(path).exists()),
            Arc::new(Self::lock_install),
        )
    }

    pub fn with_deps(
        service: Arc<dyn DriverService>,
        sleep: SleepFn,
        file_exists: FileExistsFn,
        lock_install: InstallLockFn,
    ) -> Self {
        Self {
            service,
            sleep,
            file_exists,
            lock_install,
        }
    }

    /// Waits while another program is starting or stopping the driver, so the engine's open
    /// can't reach it halfway through DriverEntry. Returns what it waited for, or None when it
    /// didn't wait.
    pub fn wait_while_driver_is_changing(&self, cancel: &CancelToken) -> Result<Option<String>, PreflightError> {
        let mut state = self.try_query_state();
        let mut waited = Duration::ZERO;
        while matches!(state, Some(DriverServiceState::StartPending | DriverServiceState::StopPending))
            && waited < PENDING_LIMIT
        {
            (self.sleep)(POLL_INTERVAL, cancel).map_err(|_| PreflightError::Cancelled)?;
            waited += POLL_INTERVAL;
            state = self.try_query_state();
        }
        if state == Some(DriverServiceState::StartPending) {
            return Err(PreflightError::StillStarting(format!(
                "Another program has been starting the WinDivert driver for over {} s. Opening it before it finishes can crash Windows, so the engine didn't start. Restart Windows and try again.",
                PENDING_LIMIT.as_secs()
            )));
        }
        if waited.is_zero() {
            Ok(None)
        } else {
            Ok(Some(format!(
                "Waited {} ms for another program to finish starting or stopping the WinDivert driver.",
                waited.as_millis()
            )))
        }
    }

    /// Opens the handle that loads the driver. When that fails with error 2 or 3 it finds out
    /// why: a dead registration another program left is removed and the open tried once more,
    /// and otherwise the error says what was found.
    pub fn open_loading_driver<T, F, D>(
        &self,
        mut open: F,
        driver_folder: D,
    ) -> Result<T, WinDivertOpenException>
    where
        F: FnMut() -> Result<T, WinDivertOpenException>,
        D: FnOnce() -> String,
    {
        match open() {
            Ok(value) => Ok(value),
            Err(ex) if matches!(ex.native_error_code, 2 | 3) => {
                let diagnosis = self.diagnose_missing_file(&driver_folder());
                if !diagnosis.retry_open {
                    return Err(ex.with_detail(diagnosis.reason));
                }
                eprintln!("{}", diagnosis.reason);
                match open() {
                    Ok(value) => Ok(value),
                    Err(retry_failure) => {
                        let detail = after_failed_retry(&diagnosis, retry_failure.native_error_code);
                        Err(retry_failure.with_detail(detail))
                    }
                }
            }
            Err(ex) => Err(ex),
        }
    }

    /// Explains an open that failed with error 2 or 3, and removes a registration whose driver
    /// file is gone when that's safe. `driver_folder` holds the WinDivert.dll that was loaded,
    /// which looks for WinDivert64.sys next to itself.
    pub fn diagnose_missing_file(&self, driver_folder: &str) -> MissingFileDiagnosis {
        let our_driver = join_path(driver_folder, "WinDivert64.sys");
        if !(self.file_exists)(&our_driver) {
            return MissingFileDiagnosis {
                retry_open: false,
                reason: format!(
                    "WinDivert64.sys is missing from {driver_folder}. Antivirus software often quarantines it. Restore it from quarantine and allow it, or reinstall OpenNetLimit-RS."
                ),
            };
        }

        let image_path = self.try_registered_image_path();
        let Some(image_path) = image_path else {
            return MissingFileDiagnosis {
                retry_open: false,
                reason: format!(
                    "WinDivert64.sys is in {driver_folder} and no other program's WinDivert driver registration was found, so Windows is missing another file the driver needs. Reinstall OpenNetLimit-RS, and check whether antivirus blocked part of it."
                ),
            };
        };

        let Some(registered) = Self::image_path_to_file(Some(&image_path), None) else {
            return MissingFileDiagnosis {
                retry_open: false,
                reason: format!(
                    "The shared WinDivert driver service points at {image_path}, a path OpenNetLimit-RS can't check, and Windows couldn't find a file it needs. If no other program is using WinDivert, run `sc.exe delete WinDivert` from an administrator prompt, then restart OpenNetLimit-RS."
                ),
            };
        };
        if (self.file_exists)(&registered) {
            return MissingFileDiagnosis {
                retry_open: false,
                reason: format!(
                    "The shared WinDivert driver service points at {registered}, and Windows still couldn't find a file it needs."
                ),
            };
        }

        let install_lock = (self.lock_install)();
        let Some(_install_lock) = install_lock else {
            return Self::left_in_place(&registered);
        };

        // Read again under the lock: another program may have replaced the registration since.
        let registered_now = Self::image_path_to_file(self.try_registered_image_path().as_deref(), None);
        if !registered_now.as_deref().is_some_and(|now| now.eq_ignore_ascii_case(&registered)) {
            return MissingFileDiagnosis {
                retry_open: true,
                reason: format!(
                    "The shared WinDivert driver service pointed at {registered}, which no longer exists, and another program changed it while OpenNetLimit-RS was checking. It was left alone."
                ),
            };
        }
        if self.try_query_state() != Some(DriverServiceState::Stopped) {
            return Self::left_in_place(&registered);
        }

        match self.service.delete_registration() {
            Ok(()) => MissingFileDiagnosis {
                retry_open: true,
                reason: format!(
                    "Removed a WinDivert driver registration left by another program. It pointed at {registered}, which no longer exists."
                ),
            },
            Err(error) if error.code == ERROR_SERVICE_MARKED_FOR_DELETE => MissingFileDiagnosis {
                retry_open: false,
                reason: format!(
                    "The shared WinDivert driver service points at {registered}, which no longer exists. Windows is already removing it, but a program still has it open, often the Services window. Close that program or restart Windows, then restart OpenNetLimit-RS."
                ),
            },
            Err(error) => MissingFileDiagnosis {
                retry_open: false,
                reason: format!(
                    "The shared WinDivert driver service points at {registered}, which no longer exists, and removing it failed ({}). Run `sc.exe delete WinDivert` from an administrator prompt, then restart OpenNetLimit-RS.",
                    error.formatted()
                ),
            },
        }
    }

    fn left_in_place(registered: &str) -> MissingFileDiagnosis {
        MissingFileDiagnosis {
            retry_open: false,
            reason: format!(
                "The shared WinDivert driver service points at {registered}, which no longer exists. Another program registered it. Restart Windows, or run `sc.exe delete WinDivert` from an administrator prompt, then restart OpenNetLimit-RS."
            ),
        }
    }

    /// The file a service ImagePath names. Kernel driver paths come as `\??\C:\...`,
    /// `\??\UNC\server\...`, `\SystemRoot\...` or `System32\drivers\...`. None for an empty path
    /// or a kernel object path such as `\Device\...` or `\??\GLOBALROOT\...`, which a user-mode
    /// check can't follow.
    pub fn image_path_to_file(image_path: Option<&str>, system_root: Option<&str>) -> Option<String> {
        let raw = image_path?;
        if raw.trim().is_empty() {
            return None;
        }
        let default_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let system_root = system_root.unwrap_or(&default_root);
        let path = raw.trim().trim_matches('"');

        if let Some(rest) = strip_prefix_ignore_case(path, r"\??\UNC\")
            .or_else(|| strip_prefix_ignore_case(path, r"\\?\UNC\"))
        {
            return Some(format!(r"\\{rest}"));
        }
        if let Some(rest) = strip_prefix_ignore_case(path, r"\??\")
            .or_else(|| strip_prefix_ignore_case(path, r"\\?\"))
        {
            // GLOBALROOT\Device\... and Volume{GUID}\... are object paths too. Taken as relative
            // paths they'd never exist, and a driver that does exist could be removed.
            let bytes = rest.as_bytes();
            if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
                return Some(rest.to_string());
            }
            return None;
        }
        if let Some(rest) = strip_prefix_ignore_case(path, r"\SystemRoot\") {
            return Some(combine_system_root(system_root, rest));
        }
        if path.starts_with('\\') && !path.starts_with(r"\\") {
            return None;
        }
        let rooted = path.starts_with(r"\\")
            || (path.len() >= 2 && path.as_bytes()[0].is_ascii_alphabetic() && path.as_bytes()[1] == b':');
        if !rooted {
            return Some(combine_system_root(system_root, path));
        }
        Some(path.to_string())
    }

    fn try_query_state(&self) -> Option<DriverServiceState> {
        self.service.query_state().ok()
    }

    fn try_registered_image_path(&self) -> Option<String> {
        self.service.registered_image_path().ok().flatten()
    }

    /// Takes WinDivert's named install mutex. Returns None when another program holds it for
    /// longer than the lock limit, or when the mutex can't be opened.
    pub fn lock_install() -> Option<Box<dyn Any + Send>> {
        Self::lock_install_for(INSTALL_LOCK_LIMIT_MS)
    }

    fn lock_install_for(timeout_ms: u32) -> Option<Box<dyn Any + Send>> {
        let name: Vec<u16> = INSTALL_MUTEX_NAME.encode_utf16().chain(std::iter::once(0)).collect();
        let mutex = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        if mutex == 0 {
            return None;
        }
        let wait = unsafe { sys::WaitForSingleObject(mutex, timeout_ms) };
        // WAIT_OBJECT_0 = 0, WAIT_ABANDONED = 0x80 (a program died holding it; we own it now).
        if wait == 0 || wait == 0x80 {
            Some(Box::new(HeldMutex(mutex)))
        } else {
            unsafe {
                sys::CloseHandle(mutex);
            }
            None
        }
    }

    /// Sleeps for `delay`, returning early with `CancelledError` when the token is cancelled.
    pub fn sleep(delay: Duration, cancel: &CancelToken) -> Result<(), CancelledError> {
        sleep_interruptible(delay, cancel)
    }
}

/// Default sleep implementation: checks the token between short slices so a stop never waits
/// for a long poll interval.
pub fn sleep_interruptible(delay: Duration, cancel: &CancelToken) -> Result<(), CancelledError> {
    if cancel.is_cancelled() {
        return Err(CancelledError);
    }
    let deadline = std::time::Instant::now() + delay;
    loop {
        if cancel.is_cancelled() {
            return Err(CancelledError);
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            return Ok(());
        }
        let remaining = deadline - now;
        std::thread::sleep(remaining.min(Duration::from_millis(10)));
    }
}

fn strip_prefix_ignore_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let head = value.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        Some(&value[prefix.len()..])
    } else {
        None
    }
}

fn join_path(folder: &str, file: &str) -> String {
    let folder = folder.trim_end_matches(['\\', '/']);
    if folder.is_empty() {
        file.to_string()
    } else {
        format!("{folder}\\{file}")
    }
}

fn combine_system_root(system_root: &str, rest: &str) -> String {
    let root = system_root.trim_end_matches(['\\', '/']);
    let rest = rest.trim_start_matches(['\\', '/']);
    format!("{root}\\{rest}")
}

struct HeldMutex(Handle);

impl Drop for HeldMutex {
    fn drop(&mut self) {
        unsafe {
            ReleaseMutex(self.0);
            sys::CloseHandle(self.0);
        }
    }
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateMutexW(attributes: *const std::ffi::c_void, initial_owner: i32, name: *const u16) -> Handle;
    fn ReleaseMutex(mutex: Handle) -> i32;
}

/// Used by tests to build a fake failing driver service error.
pub fn service_error(code: i32) -> DriverServiceError {
    DriverServiceError::from_code(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;
    use std::collections::{HashSet, VecDeque};
    use std::sync::atomic::{AtomicBool, Ordering};

    const OUR_FOLDER: &str = r"C:\Program Files\OpenNetLimit\runtimes\win-x64\native";
    const OUR_DRIVER: &str = r"C:\Program Files\OpenNetLimit\runtimes\win-x64\native\WinDivert64.sys";
    const GONE_DRIVER: &str = r"C:\Tools\OldVpn\WinDivert64.sys";

    #[derive(Default)]
    struct FakeDriverService {
        states: Mutex<VecDeque<DriverServiceState>>,
        last: Mutex<Option<DriverServiceState>>,
        image_path: Mutex<Option<String>>,
        query_failure: Mutex<Option<DriverServiceError>>,
        image_path_failure: Mutex<Option<DriverServiceError>>,
        delete_failure: Mutex<Option<DriverServiceError>>,
        deleted: Mutex<bool>,
        delete_attempts: Mutex<i32>,
        queries: Mutex<i32>,
        after_image_path_read: Mutex<Option<Arc<dyn Fn(&FakeDriverService) + Send + Sync>>>,
    }

    impl FakeDriverService {
        fn new(states: &[DriverServiceState]) -> Arc<Self> {
            let service = Arc::new(Self::default());
            {
                let mut queue = service.states.lock();
                for &state in states {
                    queue.push_back(state);
                }
            }
            service
        }
        fn set_image_path(&self, path: Option<&str>) {
            *self.image_path.lock() = path.map(str::to_string);
        }
        fn deleted(&self) -> bool {
            *self.deleted.lock()
        }
        fn delete_attempts(&self) -> i32 {
            *self.delete_attempts.lock()
        }
        fn queries(&self) -> i32 {
            *self.queries.lock()
        }
    }

    impl DriverService for FakeDriverService {
        fn query_state(&self) -> Result<DriverServiceState, DriverServiceError> {
            *self.queries.lock() += 1;
            if let Some(error) = self.query_failure.lock().clone() {
                return Err(error);
            }
            let next = self.states.lock().pop_front();
            if let Some(state) = next {
                *self.last.lock() = Some(state);
            }
            let last = *self.last.lock();
            Ok(last.unwrap_or(DriverServiceState::NotInstalled))
        }
        fn registered_image_path(&self) -> Result<Option<String>, DriverServiceError> {
            if let Some(error) = self.image_path_failure.lock().clone() {
                return Err(error);
            }
            let path = self.image_path.lock().clone();
            if let Some(callback) = self.after_image_path_read.lock().clone() {
                callback(self);
            }
            Ok(path)
        }
        fn delete_registration(&self) -> Result<(), DriverServiceError> {
            *self.delete_attempts.lock() += 1;
            if let Some(error) = self.delete_failure.lock().clone() {
                return Err(error);
            }
            *self.deleted.lock() = true;
            Ok(())
        }
        fn stop(&self) -> Result<(), DriverServiceError> {
            Ok(())
        }
    }

    fn preflight_with(
        service: Arc<FakeDriverService>,
        sleeps: Option<Arc<Mutex<Vec<Duration>>>>,
        lock_install: Option<InstallLockFn>,
        existing_files: &[&str],
    ) -> DriverPreflight {
        let files: HashSet<String> = existing_files.iter().map(|f| f.to_ascii_lowercase()).collect();
        let sleep: SleepFn = Arc::new(move |delay, cancel| {
            if cancel.is_cancelled() {
                return Err(CancelledError);
            }
            if let Some(list) = &sleeps {
                list.lock().push(delay);
            }
            Ok(())
        });
        DriverPreflight::with_deps(
            service,
            sleep,
            Arc::new(move |path| files.contains(&path.to_ascii_lowercase())),
            lock_install.unwrap_or_else(|| Arc::new(|| Some(Box::new(0u8) as Box<dyn Any + Send>))),
        )
    }

    fn preflight(service: Arc<FakeDriverService>, sleeps: Option<Arc<Mutex<Vec<Duration>>>>, files: &[&str]) -> DriverPreflight {
        preflight_with(service, sleeps, None, files)
    }

    fn open_error(code: i32) -> WinDivertOpenException {
        WinDivertOpenException::new(
            super::super::windivert_open_exception::WinDivertLayer::Flow,
            super::super::windivert_open_exception::WINDIVERT_FLAG_SNIFF
                | super::super::windivert_open_exception::WINDIVERT_FLAG_RECV_ONLY,
            code,
            "native text",
        )
    }

    #[test]
    fn settled_driver_is_opened_right_away() {
        for state in [
            DriverServiceState::NotInstalled,
            DriverServiceState::Stopped,
            DriverServiceState::Running,
        ] {
            let sleeps = Arc::new(Mutex::new(Vec::new()));
            let note = preflight(FakeDriverService::new(&[state]), Some(sleeps.clone()), &[])
                .wait_while_driver_is_changing(&CancelToken::new())
                .unwrap();
            assert!(note.is_none());
            assert!(sleeps.lock().is_empty());
        }
    }

    #[test]
    fn driver_start_pending_is_waited_until_it_runs() {
        let sleeps = Arc::new(Mutex::new(Vec::new()));
        let service = FakeDriverService::new(&[
            DriverServiceState::StartPending,
            DriverServiceState::StartPending,
            DriverServiceState::Running,
        ]);
        let note = preflight(service.clone(), Some(sleeps.clone()), &[])
            .wait_while_driver_is_changing(&CancelToken::new())
            .unwrap();
        assert_eq!(sleeps.lock().len(), 2);
        assert_eq!(service.queries(), 3);
        assert!(note.unwrap().contains("Waited"));
    }

    #[test]
    fn driver_still_starting_after_limit_refuses_to_open() {
        let sleeps = Arc::new(Mutex::new(Vec::new()));
        let service = FakeDriverService::new(&[DriverServiceState::StartPending]);
        let error = preflight(service, Some(sleeps.clone()), &[])
            .wait_while_driver_is_changing(&CancelToken::new())
            .unwrap_err();
        let PreflightError::StillStarting(message) = error else {
            panic!("expected StillStarting");
        };
        assert!(message.contains("Restart Windows"));
        let total: Duration = sleeps.lock().iter().copied().sum();
        assert_eq!(total, PENDING_LIMIT);
    }

    #[test]
    fn driver_still_stopping_after_limit_is_opened_anyway() {
        let sleeps = Arc::new(Mutex::new(Vec::new()));
        let service = FakeDriverService::new(&[DriverServiceState::StopPending]);
        let note = preflight(service, Some(sleeps.clone()), &[])
            .wait_while_driver_is_changing(&CancelToken::new())
            .unwrap();
        assert!(note.is_some());
        let total: Duration = sleeps.lock().iter().copied().sum();
        assert_eq!(total, PENDING_LIMIT);
    }

    #[test]
    fn unreadable_state_is_not_waited_on_and_stop_during_wait_ends_it() {
        let sleeps = Arc::new(Mutex::new(Vec::new()));
        let service = FakeDriverService::new(&[]);
        *service.query_failure.lock() = Some(DriverServiceError::new(5, "Access is denied."));
        let note = preflight(service, Some(sleeps.clone()), &[])
            .wait_while_driver_is_changing(&CancelToken::new())
            .unwrap();
        assert!(note.is_none());
        assert!(sleeps.lock().is_empty());

        let service = FakeDriverService::new(&[DriverServiceState::StartPending]);
        let cancel = CancelToken::new();
        cancel.cancel();
        let error = preflight(service.clone(), None, &[])
            .wait_while_driver_is_changing(&cancel)
            .unwrap_err();
        assert_eq!(error, PreflightError::Cancelled);
        assert_eq!(service.queries(), 1);
    }

    #[test]
    fn quarantined_driver_file_is_named_as_cause() {
        let service = FakeDriverService::new(&[DriverServiceState::NotInstalled]);
        let diagnosis = preflight(service.clone(), None, &[]).diagnose_missing_file(OUR_FOLDER);
        assert!(!diagnosis.retry_open);
        assert!(diagnosis.reason.contains(&format!("WinDivert64.sys is missing from {OUR_FOLDER}")));
        assert!(diagnosis.reason.contains("quarantine"));
        assert!(!service.deleted());
    }

    #[test]
    fn stopped_registration_for_deleted_folder_is_removed() {
        let service = FakeDriverService::new(&[DriverServiceState::Stopped]);
        service.set_image_path(Some(&format!(r"\??\{GONE_DRIVER}")));
        let diagnosis = preflight(service.clone(), None, &[OUR_DRIVER]).diagnose_missing_file(OUR_FOLDER);
        assert!(diagnosis.retry_open);
        assert!(service.deleted());
        assert!(diagnosis.reason.contains(&format!("It pointed at {GONE_DRIVER},")));
        assert!(!diagnosis.reason.contains(r"\??\"));
    }

    #[test]
    fn running_registration_for_deleted_folder_is_left_alone() {
        let service = FakeDriverService::new(&[DriverServiceState::Running]);
        service.set_image_path(Some(GONE_DRIVER));
        let diagnosis = preflight(service.clone(), None, &[OUR_DRIVER]).diagnose_missing_file(OUR_FOLDER);
        assert!(!diagnosis.retry_open);
        assert_eq!(service.delete_attempts(), 0);
        assert!(diagnosis.reason.contains(GONE_DRIVER));
        assert!(diagnosis.reason.contains("sc.exe delete WinDivert"));
    }

    #[test]
    fn registration_not_listed_state_unreadable_and_file_exists_are_untouched() {
        let service = FakeDriverService::new(&[DriverServiceState::NotInstalled]);
        service.set_image_path(Some(GONE_DRIVER));
        let diagnosis = preflight(service.clone(), None, &[OUR_DRIVER]).diagnose_missing_file(OUR_FOLDER);
        assert!(!diagnosis.retry_open);
        assert_eq!(service.delete_attempts(), 0);

        let service = FakeDriverService::new(&[]);
        service.set_image_path(Some(GONE_DRIVER));
        *service.query_failure.lock() = Some(DriverServiceError::new(5, "Access is denied."));
        let diagnosis = preflight(service.clone(), None, &[OUR_DRIVER]).diagnose_missing_file(OUR_FOLDER);
        assert!(!diagnosis.retry_open);
        assert_eq!(service.delete_attempts(), 0);

        let other = r"C:\Tools\Vpn\WinDivert64.sys";
        let service = FakeDriverService::new(&[DriverServiceState::Stopped]);
        service.set_image_path(Some(other));
        let diagnosis = preflight(service.clone(), None, &[OUR_DRIVER, other]).diagnose_missing_file(OUR_FOLDER);
        assert!(!diagnosis.retry_open);
        assert_eq!(service.delete_attempts(), 0);
        assert!(diagnosis.reason.contains(other));
    }

    #[test]
    fn stale_registration_failures_are_explained() {
        let service = FakeDriverService::new(&[DriverServiceState::Stopped]);
        service.set_image_path(Some(GONE_DRIVER));
        *service.delete_failure.lock() = Some(DriverServiceError::new(5, "Access is denied."));
        let diagnosis = preflight(service.clone(), None, &[OUR_DRIVER]).diagnose_missing_file(OUR_FOLDER);
        assert!(!diagnosis.retry_open);
        assert_eq!(service.delete_attempts(), 1);
        assert!(diagnosis.reason.contains("removing it failed"));
        assert!(diagnosis.reason.contains("sc.exe delete WinDivert"));

        let service = FakeDriverService::new(&[DriverServiceState::Stopped]);
        service.set_image_path(Some(GONE_DRIVER));
        *service.delete_failure.lock() = Some(DriverServiceError::new(1072, "marked for delete"));
        let diagnosis = preflight(service.clone(), None, &[OUR_DRIVER]).diagnose_missing_file(OUR_FOLDER);
        assert!(!diagnosis.retry_open);
        assert!(diagnosis.reason.contains("Services window"));
        assert!(!diagnosis.reason.contains("sc.exe delete"));
    }

    #[test]
    fn registration_changed_while_checked_is_left_alone_and_opened_again() {
        let lock_held = Arc::new(Mutex::new(Vec::<bool>::new()));
        let held_flag = Arc::new(AtomicBool::new(false));
        let service = FakeDriverService::new(&[DriverServiceState::Stopped]);
        service.set_image_path(Some(GONE_DRIVER));
        {
            let lock_held = lock_held.clone();
            let held_flag = held_flag.clone();
            *service.after_image_path_read.lock() = Some(Arc::new(move |s: &FakeDriverService| {
                lock_held.lock().push(held_flag.load(Ordering::SeqCst));
                s.set_image_path(Some(r"C:\Tools\NewVpn\WinDivert64.sys"));
            }));
        }
        struct RecordingLock(Arc<AtomicBool>);
        impl Drop for RecordingLock {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }
        let held_for_lock = held_flag.clone();
        let lock: InstallLockFn = Arc::new(move || {
            held_for_lock.store(true, Ordering::SeqCst);
            Some(Box::new(RecordingLock(held_for_lock.clone())))
        });
        let diagnosis = preflight_with(service.clone(), None, Some(lock), &[OUR_DRIVER]).diagnose_missing_file(OUR_FOLDER);
        assert!(diagnosis.retry_open);
        assert_eq!(service.delete_attempts(), 0);
        assert!(diagnosis.reason.contains("changed it"));
        assert_eq!(*lock_held.lock(), vec![false, true]);
        assert!(!held_flag.load(Ordering::SeqCst));
    }

    #[test]
    fn volume_and_kernel_paths_are_never_removed() {
        for path in [
            r"\??\GLOBALROOT\Device\HarddiskVolume3\Tools\WinDivert64.sys",
            r"\Device\HarddiskVolume3\Tools\WinDivert64.sys",
        ] {
            let service = FakeDriverService::new(&[DriverServiceState::Stopped]);
            service.set_image_path(Some(path));
            let diagnosis = preflight(service.clone(), None, &[OUR_DRIVER]).diagnose_missing_file(OUR_FOLDER);
            assert!(!diagnosis.retry_open);
            assert_eq!(service.delete_attempts(), 0);
            assert!(diagnosis.reason.contains(path));
        }
    }

    #[test]
    fn install_lock_held_by_another_program_leaves_registration_alone() {
        let service = FakeDriverService::new(&[DriverServiceState::Stopped]);
        service.set_image_path(Some(GONE_DRIVER));
        let no_lock: InstallLockFn = Arc::new(|| None);
        let diagnosis = preflight_with(service.clone(), None, Some(no_lock), &[OUR_DRIVER]).diagnose_missing_file(OUR_FOLDER);
        assert!(!diagnosis.retry_open);
        assert_eq!(service.delete_attempts(), 0);
        assert!(diagnosis.reason.contains(GONE_DRIVER));
    }

    #[test]
    fn image_path_is_turned_into_the_file_it_names() {
        let cases: &[(&str, Option<&str>)] = &[
            (r"\??\C:\Tools\WinDivert64.sys", Some(r"C:\Tools\WinDivert64.sys")),
            (r"\\?\C:\Tools\WinDivert64.sys", Some(r"C:\Tools\WinDivert64.sys")),
            (r"\??\UNC\server\share\WinDivert64.sys", Some(r"\\server\share\WinDivert64.sys")),
            (r#""C:\Program Files\X\WinDivert64.sys""#, Some(r"C:\Program Files\X\WinDivert64.sys")),
            (r"\SystemRoot\System32\drivers\WinDivert64.sys", Some(r"D:\Win\System32\drivers\WinDivert64.sys")),
            (r"System32\drivers\WinDivert64.sys", Some(r"D:\Win\System32\drivers\WinDivert64.sys")),
            (r"C:\Tools\WinDivert64.sys", Some(r"C:\Tools\WinDivert64.sys")),
            (r"\Device\HarddiskVolume3\Tools\WinDivert64.sys", None),
            (r"\??\GLOBALROOT\Device\HarddiskVolume3\Tools\WinDivert64.sys", None),
            (r"\??\Volume{1b3c5e7a-0000-0000-0000-100000000000}\Tools\WinDivert64.sys", None),
            (r"\\?\Volume{1b3c5e7a-0000-0000-0000-100000000000}\Tools\WinDivert64.sys", None),
            ("", None),
        ];
        for (input, expected) in cases {
            assert_eq!(
                DriverPreflight::image_path_to_file(Some(input), Some(r"D:\Win")).as_deref(),
                *expected,
                "input {input}"
            );
        }
        assert_eq!(DriverPreflight::image_path_to_file(None, Some(r"D:\Win")), None);
    }

    #[test]
    fn install_lock_keeps_other_threads_out_until_released() {
        let lock = DriverPreflight::lock_install_for(0);
        assert!(lock.is_some());
        let free_while_held = std::thread::spawn(|| DriverPreflight::lock_install_for(0).is_none()).join().unwrap_or(false);
        assert!(free_while_held);
        drop(lock);
        let lock_again = std::thread::spawn(|| {
            let held = DriverPreflight::lock_install_for(0);
            let ok = held.is_some();
            drop(held);
            ok
        })
        .join()
        .unwrap_or(false);
        assert!(lock_again);
    }

    #[test]
    fn real_sleep_ends_when_stopped_and_waits_when_not() {
        let cancel = CancelToken::new();
        let start = std::time::Instant::now();
        let handle = {
            let cancel = cancel.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(50));
                cancel.cancel();
            })
        };
        let result = sleep_interruptible(Duration::from_secs(30), &cancel);
        assert_eq!(result, Err(CancelledError));
        assert!(start.elapsed() < Duration::from_secs(10));
        handle.join().unwrap();

        let start = std::time::Instant::now();
        sleep_interruptible(Duration::from_millis(50), &CancelToken::new()).unwrap();
        assert!(start.elapsed() >= Duration::from_millis(40));
    }

    #[test]
    fn open_that_works_is_not_checked_and_other_errors_keep_their_own() {
        let service = FakeDriverService::new(&[DriverServiceState::Stopped]);
        service.set_image_path(Some(GONE_DRIVER));
        let result = preflight(service.clone(), None, &[OUR_DRIVER])
            .open_loading_driver(|| Ok::<_, WinDivertOpenException>("handle"), || OUR_FOLDER.to_string())
            .unwrap();
        assert_eq!(result, "handle");
        assert_eq!(service.queries(), 0);

        let original = open_error(5);
        let thrown = preflight(service.clone(), None, &[OUR_DRIVER])
            .open_loading_driver(|| Err::<String, _>(original.clone()), || OUR_FOLDER.to_string())
            .unwrap_err();
        assert_eq!(thrown, original);
        assert_eq!(service.delete_attempts(), 0);
    }

    #[test]
    fn open_failing_on_dead_registration_removes_it_and_retries() {
        let service = FakeDriverService::new(&[DriverServiceState::Stopped]);
        service.set_image_path(Some(GONE_DRIVER));
        let opens = Arc::new(Mutex::new(0));
        let opens_clone = opens.clone();
        let result = preflight(service.clone(), None, &[OUR_DRIVER]).open_loading_driver(
            move || {
                let mut count = opens_clone.lock();
                *count += 1;
                if *count == 1 {
                    Err(open_error(3))
                } else {
                    Ok("handle")
                }
            },
            || OUR_FOLDER.to_string(),
        );
        assert_eq!(result.unwrap(), "handle");
        assert_eq!(*opens.lock(), 2);
        assert!(service.deleted());
    }

    #[test]
    fn open_failing_again_after_removal_says_what_removed_and_what_holds_it() {
        let service = FakeDriverService::new(&[DriverServiceState::Stopped]);
        service.set_image_path(Some(GONE_DRIVER));
        let opens = Arc::new(Mutex::new(0));
        let opens_clone = opens.clone();
        let thrown = preflight(service.clone(), None, &[OUR_DRIVER])
            .open_loading_driver::<String, _, _>(
                move || {
                    let mut count = opens_clone.lock();
                    *count += 1;
                    Err(open_error(if *count == 1 { 2 } else { 1072 }))
                },
                || OUR_FOLDER.to_string(),
            )
            .unwrap_err();
        assert_eq!(*opens.lock(), 2);
        assert_eq!(thrown.native_error_code, 1072);
        assert!(thrown.reason().contains(GONE_DRIVER));
        assert!(thrown.reason().contains("Services window"));
    }

    #[test]
    fn open_failing_on_quarantined_file_is_not_retried() {
        let service = FakeDriverService::new(&[DriverServiceState::NotInstalled]);
        let opens = Arc::new(Mutex::new(0));
        let opens_clone = opens.clone();
        let thrown = preflight(service, None, &[])
            .open_loading_driver::<String, _, _>(
                move || {
                    *opens_clone.lock() += 1;
                    Err(open_error(2))
                },
                || OUR_FOLDER.to_string(),
            )
            .unwrap_err();
        assert_eq!(*opens.lock(), 1);
        assert_eq!(thrown.native_error_code, 2);
        assert!(thrown.reason().contains("quarantine"));
        assert!(thrown.to_string().contains("quarantine"));
    }
}
