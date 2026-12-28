//! Windows Service Control Manager host and console-mode runner for `onl-service`.
//!
//! Service name: `OpenNetLimit`. `run_dispatcher()` connects to the SCM and returns `false`
//! when the process wasn't started by the SCM (`ERROR_FAILED_SERVICE_CONTROLLER_CONNECT`), in
//! which case `main` falls back to `run_console()`.

use crate::engine_host::EngineHost;
use crate::logging;
use crate::paths::default_data_dir;
use parking_lot::Mutex;
use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::Arc;

type Handle = isize;

const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
const SERVICE_STOPPED: u32 = 0x0000_0001;
const SERVICE_START_PENDING: u32 = 0x0000_0002;
const SERVICE_STOP_PENDING: u32 = 0x0000_0003;
const SERVICE_RUNNING: u32 = 0x0000_0004;
const SERVICE_ACCEPT_STOP: u32 = 0x0000_0001;
const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x0000_0004;
const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
const SERVICE_CONTROL_INTERROGATE: u32 = 0x0000_0004;
const SERVICE_CONTROL_SHUTDOWN: u32 = 0x0000_0005;
const ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: u32 = 1063;
const NO_ERROR: u32 = 0;
const INFINITE: u32 = 0xFFFF_FFFF;
const CTRL_C_EVENT: u32 = 0;
const CTRL_BREAK_EVENT: u32 = 1;
const CTRL_CLOSE_EVENT: u32 = 2;
const CTRL_LOGOFF_EVENT: u32 = 5;
const CTRL_SHUTDOWN_EVENT: u32 = 6;
const SERVICE_NAME: &str = "OpenNetLimit";

#[repr(C)]
#[derive(Clone, Copy)]
struct ServiceStatus {
    service_type: u32,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    check_point: u32,
    wait_hint: u32,
}

#[repr(C)]
struct ServiceTableEntryW {
    service_name: *mut u16,
    service_proc: Option<unsafe extern "system" fn(u32, *mut *mut u16)>,
}

#[allow(non_snake_case)]
#[link(name = "advapi32")]
extern "system" {
    fn StartServiceCtrlDispatcherW(service_table: *const ServiceTableEntryW) -> i32;
    fn RegisterServiceCtrlHandlerExW(
        service_name: *const u16,
        handler: Option<unsafe extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32>,
        context: *mut c_void,
    ) -> Handle;
    fn SetServiceStatus(handle: Handle, status: *const ServiceStatus) -> i32;
}

#[allow(non_snake_case)]
#[link(name = "kernel32")]
extern "system" {
    fn CreateEventW(
        event_attributes: *const c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> Handle;
    fn SetEvent(event: Handle) -> i32;
    fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
    fn CloseHandle(handle: Handle) -> i32;
    fn GetLastError() -> u32;
    fn SetConsoleCtrlHandler(
        handler: Option<unsafe extern "system" fn(u32) -> i32>,
        add: i32,
    ) -> i32;
}

fn to_wide(value: &str) -> Vec<u16> {
    OsStr::new(value).encode_wide().chain(std::iter::once(0)).collect()
}

struct ScmState {
    status_handle: Handle,
    current_state: u32,
    controls_accepted: u32,
    check_point: u32,
}

impl ScmState {
    const fn new() -> Self {
        Self {
            status_handle: 0,
            current_state: SERVICE_START_PENDING,
            controls_accepted: 0,
            check_point: 0,
        }
    }
}

static SCM_STATE: Mutex<ScmState> = Mutex::new(ScmState::new());
static SERVICE_STOP_EVENT: AtomicIsize = AtomicIsize::new(0);

fn publish_status(state: &mut ScmState, new_state: u32, controls: u32, checkpoint: u32, wait_hint: u32) {
    state.current_state = new_state;
    state.controls_accepted = controls;
    state.check_point = checkpoint;
    if state.status_handle != 0 {
        let status = ServiceStatus {
            service_type: SERVICE_WIN32_OWN_PROCESS,
            current_state: new_state,
            controls_accepted: controls,
            win32_exit_code: NO_ERROR,
            service_specific_exit_code: 0,
            check_point: checkpoint,
            wait_hint,
        };
        unsafe {
            SetServiceStatus(state.status_handle, &status);
        }
    }
}

unsafe extern "system" fn service_control_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            let event = SERVICE_STOP_EVENT.load(Ordering::SeqCst);
            if event != 0 {
                SetEvent(event);
            }
            let mut state = SCM_STATE.lock();
            if state.current_state == SERVICE_RUNNING || state.current_state == SERVICE_START_PENDING {
                let checkpoint = state.check_point.saturating_add(1);
                publish_status(&mut state, SERVICE_STOP_PENDING, 0, checkpoint, 5000);
            }
        }
        SERVICE_CONTROL_INTERROGATE => {
            let mut state = SCM_STATE.lock();
            let (current, controls, checkpoint) =
                (state.current_state, state.controls_accepted, state.check_point);
            publish_status(&mut state, current, controls, checkpoint, 0);
        }
        _ => {}
    }
    NO_ERROR
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let name = to_wide(SERVICE_NAME);
    let handle = RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(service_control_handler), ptr::null_mut());
    if handle == 0 {
        return;
    }
    let stop_event = CreateEventW(ptr::null(), 1, 0, ptr::null());
    if stop_event == 0 {
        let mut state = SCM_STATE.lock();
        state.status_handle = handle;
        publish_status(&mut state, SERVICE_STOPPED, 0, 0, 0);
        return;
    }
    SERVICE_STOP_EVENT.store(stop_event, Ordering::SeqCst);
    {
        let mut state = SCM_STATE.lock();
        state.status_handle = handle;
        publish_status(&mut state, SERVICE_START_PENDING, 0, 1, 30_000);
    }

    logging::info("OpenNetLimit-RS service starting");
    let host: Arc<EngineHost> = EngineHost::new(default_data_dir());
    host.start();

    {
        let mut state = SCM_STATE.lock();
        publish_status(&mut state, SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN, 0, 0);
    }
    logging::info("OpenNetLimit-RS service running");

    WaitForSingleObject(stop_event, INFINITE);
    {
        let mut state = SCM_STATE.lock();
        publish_status(&mut state, SERVICE_STOP_PENDING, 0, 2, 15_000);
    }
    logging::info("OpenNetLimit-RS service stopping");
    host.shutdown();
    SERVICE_STOP_EVENT.store(0, Ordering::SeqCst);
    CloseHandle(stop_event);
    {
        let mut state = SCM_STATE.lock();
        publish_status(&mut state, SERVICE_STOPPED, 0, 0, 0);
        state.status_handle = 0;
    }
    logging::info("OpenNetLimit-RS service stopped");
}

/// Connects to the Service Control Manager and runs as the `OpenNetLimit` service. Returns
/// `false` when not started by the SCM; the caller should then run console mode.
pub fn run_dispatcher() -> bool {
    logging::init();
    logging::debug("OpenNetLimit-RS service dispatcher starting");
    let mut name = to_wide(SERVICE_NAME);
    let table = [
        ServiceTableEntryW {
            service_name: name.as_mut_ptr(),
            service_proc: Some(service_main),
        },
        ServiceTableEntryW {
            service_name: ptr::null_mut(),
            service_proc: None,
        },
    ];
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok != 0 {
        return true;
    }
    let error = unsafe { GetLastError() };
    if error == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
        return false;
    }
    logging::error(format!(
        "StartServiceCtrlDispatcherW failed with Windows error {error}"
    ));
    true
}

// ---- Console mode ----

static CONSOLE_STOP_EVENT: AtomicIsize = AtomicIsize::new(0);
static CONSOLE_DONE_EVENT: AtomicIsize = AtomicIsize::new(0);

unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> i32 {
    match ctrl_type {
        CTRL_C_EVENT | CTRL_BREAK_EVENT => {
            let event = CONSOLE_STOP_EVENT.load(Ordering::SeqCst);
            if event != 0 {
                SetEvent(event);
            }
            1
        }
        CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT => {
            let stop = CONSOLE_STOP_EVENT.load(Ordering::SeqCst);
            if stop != 0 {
                SetEvent(stop);
            }
            // Let the main thread finish saving state and stopping the engine before Windows
            // ends the process for a console close/logoff/shutdown event.
            let done = CONSOLE_DONE_EVENT.load(Ordering::SeqCst);
            if done != 0 {
                WaitForSingleObject(done, 10_000);
            }
            1
        }
        _ => 0,
    }
}

/// Runs the service in the foreground (console mode) until Ctrl+C, Ctrl+Break, closing the
/// console window, or a shutdown/logoff event.
pub fn run_console() {
    logging::init();
    let stop_event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    let done_event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if stop_event == 0 || done_event == 0 {
        logging::error("Could not create console control events");
        if stop_event != 0 {
            unsafe {
                CloseHandle(stop_event);
            }
        }
        if done_event != 0 {
            unsafe {
                CloseHandle(done_event);
            }
        }
        return;
    }
    CONSOLE_STOP_EVENT.store(stop_event, Ordering::SeqCst);
    CONSOLE_DONE_EVENT.store(done_event, Ordering::SeqCst);
    unsafe {
        SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
    }

    let host: Arc<EngineHost> = EngineHost::new(default_data_dir());
    host.start();
    logging::info("OpenNetLimit-RS service running in console mode. Press Ctrl+C to stop.");

    unsafe {
        WaitForSingleObject(stop_event, INFINITE);
    }
    logging::info("OpenNetLimit-RS service stopping");
    host.shutdown();

    CONSOLE_STOP_EVENT.store(0, Ordering::SeqCst);
    unsafe {
        SetEvent(done_event);
        SetConsoleCtrlHandler(Some(console_ctrl_handler), 0);
        CloseHandle(stop_event);
        CloseHandle(done_event);
    }
    CONSOLE_DONE_EVENT.store(0, Ordering::SeqCst);
    logging::info("OpenNetLimit-RS service stopped");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatcher_reports_not_started_by_scm_in_a_normal_process() {
        // In an interactive test process the SCM refuses the connection with error 1063;
        // run_dispatcher must report that so main falls back to console mode. No service host
        // is constructed in that case.
        assert!(!run_dispatcher());
    }
}
