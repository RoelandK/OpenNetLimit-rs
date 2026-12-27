//! Windows named-pipe IPC server, mirroring `IPC/PipeServer.cs`.
//!
//! Wire protocol: UTF-8 one-line requests `COMMAND[ payload]\r\n` and one-line JSON replies
//! `...\r\n` (or `{"error":"..."}\r\n`). An instance is always listening for the next client;
//! Read commands are open to any local user, Write commands require an elevated client token.
//! The pipe ACL gives Administrators and the service account full control and Builtin Users
//! read/write only (no CreateNewInstance).

use crate::backend::ServiceBackend;
use crate::logging;
use onl_core::ipc::{is_valid_command, requires_admin, PIPE_NAME};
use parking_lot::Mutex;
use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const MAX_REQUEST_LINE_LENGTH: usize = 65_536;
/// The longest request from a client whose process is elevated, as much as the REST API takes:
/// a backup being restored holds every rule in one line.
pub const MAX_ELEVATED_REQUEST_LINE_LENGTH: usize = 1024 * 1024;
const MAX_REFUSING: usize = 16;
const MAX_CLIENTS_DEFAULT: usize = 64;
const MAX_NON_ADMIN_CLIENTS_DEFAULT: usize = 48;
const FIRST_LINE_DEADLINE_DEFAULT: Duration = Duration::from_secs(10);
const NAME_TAKEN_RETRY_DEFAULT: Duration = Duration::from_secs(5);
const IDLE_TIMEOUT_DEFAULT: Duration = Duration::from_secs(300);
const REFUSAL_DEADLINE: Duration = Duration::from_secs(2);
const WRITE_DEADLINE: Duration = Duration::from_secs(10);
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_PIPE_BUSY: u32 = 231;

pub type PipeNameTakenFn = Arc<dyn Fn(Option<&str>) + Send + Sync>;
/// Told the message when the pipe server crashed and is being restarted (`RunPipeServer`'s
/// `RecordLastError("pipe", ...)`).
pub type PipeRestartFailedFn = Arc<dyn Fn(&str) + Send + Sync>;

/// Upstream `RunPipeServer` backoff: `min(1000 * (1 << min(failures - 1, 5)), 30000)` ms.
pub const PIPE_RESTART_BASE_MS: u64 = 1_000;
pub const PIPE_RESTART_CAP_MS: u64 = 30_000;
pub const PIPE_RESTART_MAX_SHIFT: u32 = 5;

/// Delay after the `consecutive_failures`-th crash (1-based), matching `RunPipeServer`.
pub fn pipe_restart_delay(consecutive_failures: u32) -> Duration {
    let shift = consecutive_failures
        .saturating_sub(1)
        .min(PIPE_RESTART_MAX_SHIFT);
    let delay_ms = PIPE_RESTART_BASE_MS
        .saturating_mul(1u64 << shift)
        .min(PIPE_RESTART_CAP_MS);
    Duration::from_millis(delay_ms)
}

/// The crash-restart loop from `EngineWorker.RunPipeServer`, with its clock, stop check and
/// failure reporting injected so it can be unit-tested deterministically.
///
/// `run_once` returns `Ok(())` on normal shutdown and `Err(message)` on a crash. `sleep`
/// receives the backoff delay and returns `true` when the service stopped during the wait.
pub fn run_restart_loop<R, S, K, C>(
    mut run_once: R,
    mut sleep: S,
    mut is_stopped: K,
    mut on_crash: C,
) where
    R: FnMut() -> Result<(), String>,
    S: FnMut(Duration) -> bool,
    K: FnMut() -> bool,
    C: FnMut(u32, Duration, &str),
{
    let mut consecutive_failures = 0u32;
    while !is_stopped() {
        match run_once() {
            Ok(()) => break,
            Err(message) => {
                consecutive_failures += 1;
                let delay = pipe_restart_delay(consecutive_failures);
                on_crash(consecutive_failures, delay, &message);
                if sleep(delay) {
                    break;
                }
            }
        }
    }
}

pub type PipeHandle = isize;
pub type PipeClientIsElevatedFn = Arc<dyn Fn(PipeHandle) -> bool + Send + Sync>;
pub type PipeIdentifyClientFn = Arc<dyn Fn(PipeHandle) -> (String, bool) + Send + Sync>;

const INVALID_HANDLE_VALUE: PipeHandle = -1;
const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
const PIPE_WAIT: u32 = 0x0000_0000;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
const PIPE_UNLIMITED_INSTANCES: u32 = 255;

const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_BROKEN_PIPE: u32 = 109;
const ERROR_NO_DATA: u32 = 232;
const ERROR_PIPE_NOT_CONNECTED: u32 = 233;
const ERROR_PIPE_CONNECTED: u32 = 535;
const ERROR_IO_PENDING: u32 = 997;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_OBJECT_0_PLUS_1: u32 = WAIT_OBJECT_0 + 1;
const WAIT_TIMEOUT: u32 = 0x102;
const WAIT_FAILED: u32 = 0xFFFF_FFFF;
const INFINITE: u32 = 0xFFFF_FFFF;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_DUPLICATE: u32 = 0x0002;
const TOKEN_USER: u32 = 1;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    security_descriptor: *mut c_void,
    inherit_handle: i32,
}

#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    h_event: PipeHandle,
}

impl Overlapped {
    fn new(event: PipeHandle) -> Self {
        Self {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: event,
        }
    }
}

#[allow(non_snake_case)]
#[link(name = "kernel32")]
extern "system" {
    fn CreateNamedPipeW(
        lpName: *const u16,
        dwOpenMode: u32,
        dwPipeMode: u32,
        nMaxInstances: u32,
        nOutBufferSize: u32,
        nInBufferSize: u32,
        nDefaultTimeOut: u32,
        lpSecurityAttributes: *const SecurityAttributes,
    ) -> PipeHandle;
    fn ConnectNamedPipe(hPipe: PipeHandle, lpOverlapped: *mut Overlapped) -> i32;
    fn ReadFile(
        hFile: PipeHandle,
        lpBuffer: *mut c_void,
        nNumberOfBytesToRead: u32,
        lpNumberOfBytesRead: *mut u32,
        lpOverlapped: *mut Overlapped,
    ) -> i32;
    fn WriteFile(
        hFile: PipeHandle,
        lpBuffer: *const c_void,
        nNumberOfBytesToWrite: u32,
        lpNumberOfBytesWritten: *mut u32,
        lpOverlapped: *mut Overlapped,
    ) -> i32;
    fn GetOverlappedResult(
        hFile: PipeHandle,
        lpOverlapped: *mut Overlapped,
        lpNumberOfBytesTransferred: *mut u32,
        bWait: i32,
    ) -> i32;
    fn CancelIoEx(hFile: PipeHandle, lpOverlapped: *mut Overlapped) -> i32;
    fn CreateEventW(
        lpEventAttributes: *const c_void,
        bManualReset: i32,
        bInitialState: i32,
        lpName: *const u16,
    ) -> PipeHandle;
    fn SetEvent(hEvent: PipeHandle) -> i32;
    fn ResetEvent(hEvent: PipeHandle) -> i32;
    fn WaitForSingleObject(hHandle: PipeHandle, dwMilliseconds: u32) -> u32;
    fn WaitForMultipleObjects(
        nCount: u32,
        lpHandles: *const PipeHandle,
        bWaitAll: i32,
        dwMilliseconds: u32,
    ) -> u32;
    fn CloseHandle(hObject: PipeHandle) -> i32;
    fn GetLastError() -> u32;
    fn LocalFree(hMem: *mut c_void) -> *mut c_void;
    fn GetNamedPipeClientProcessId(hNamedPipe: PipeHandle, lpClientProcessId: *mut u32) -> i32;
    fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: i32, dwProcessId: u32) -> PipeHandle;
    fn GetCurrentProcess() -> PipeHandle;
    fn GetCurrentThread() -> PipeHandle;
}

#[allow(non_snake_case)]
#[link(name = "advapi32")]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        StringSecurityDescriptor: *const u16,
        StringSDRevision: u32,
        SecurityDescriptor: *mut *mut c_void,
        SecurityDescriptorSize: *mut u32,
    ) -> i32;
    fn ConvertStringSidToSidW(
        StringSid: *const u16,
        Sid: *mut *mut c_void,
    ) -> i32;
    fn ConvertSidToStringSidW(
        Sid: *mut c_void,
        StringSid: *mut *mut u16,
    ) -> i32;
    fn LookupAccountSidW(
        lpSystemName: *const u16,
        lpSid: *mut c_void,
        lpName: *mut u16,
        cchName: *mut u32,
        lpReferencedDomainName: *mut u16,
        cchReferencedDomainName: *mut u32,
        peUse: *mut i32,
    ) -> i32;
    fn GetTokenInformation(
        TokenHandle: PipeHandle,
        TokenInformationClass: u32,
        TokenInformation: *mut c_void,
        TokenInformationLength: u32,
        ReturnLength: *mut u32,
    ) -> i32;
    fn OpenProcessToken(
        ProcessHandle: PipeHandle,
        DesiredAccess: u32,
        TokenHandle: *mut PipeHandle,
    ) -> i32;
    fn OpenThreadToken(
        ThreadHandle: PipeHandle,
        DesiredAccess: u32,
        OpenAsSelf: i32,
        TokenHandle: *mut PipeHandle,
    ) -> i32;
    fn ImpersonateNamedPipeClient(hNamedPipe: PipeHandle) -> i32;
    fn RevertToSelf() -> i32;
    fn CheckTokenMembership(
        TokenHandle: PipeHandle,
        SidToCheck: *mut c_void,
        IsMember: *mut i32,
    ) -> i32;
}

fn to_wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

fn wide_to_string(wide: &[u16]) -> String {
    let end = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    String::from_utf16_lossy(&wide[..end])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipeError {
    CreateFailed(u32),
    ThreadFailed(String),
}

impl std::fmt::Display for PipeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PipeError::CreateFailed(code) => write!(f, "could not create the IPC pipe: Windows error {code}"),
            PipeError::ThreadFailed(message) => write!(f, "could not start the IPC accept thread: {message}"),
        }
    }
}

impl std::error::Error for PipeError {}

/// Stop signal shared by the accept loop and every client handler. The Win32 event stays open
/// until the last clone is dropped, so waiting threads never touch a closed handle.
struct PipeStop {
    event: PipeHandle,
}

unsafe impl Send for PipeStop {}
unsafe impl Sync for PipeStop {}

impl PipeStop {
    fn new() -> Result<Self, u32> {
        let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if event == 0 || event == INVALID_HANDLE_VALUE {
            return Err(unsafe { GetLastError() });
        }
        Ok(Self { event })
    }

    fn signal(&self) {
        unsafe {
            SetEvent(self.event);
        }
    }

    fn is_signaled(&self) -> bool {
        unsafe { WaitForSingleObject(self.event, 0) == WAIT_OBJECT_0 }
    }

    /// Waits up to `delay` for the stop signal; `true` when stopped.
    fn wait(&self, delay: Duration) -> bool {
        let wait_ms = delay.as_millis().clamp(1, u32::MAX as u128) as u32;
        unsafe { WaitForSingleObject(self.event, wait_ms) == WAIT_OBJECT_0 }
    }
}

impl Drop for PipeStop {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.event);
        }
    }
}

/// Handle returned by [`PipeServer::start`]. Dropping it stops the accept loop.
pub struct PipeServerHandle {
    stop: Arc<PipeStop>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl PipeServerHandle {
    /// Signals the accept loop to stop and waits for its thread to finish. Client handlers see
    /// the same stop event and close their connections.
    pub fn stop(&self) {
        self.stop.signal();
        let thread = self.thread.lock().take();
        if let Some(thread) = thread {
            let _ = thread.join();
        }
    }
}

impl Drop for PipeServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Named-pipe IPC server. Construct with an [`Arc<ServiceBackend>`], optionally adjust the
/// pipe name/limits with the builder methods, then call [`start`](Self::start).
pub struct PipeServer {
    backend: Arc<dyn ServiceBackend>,
    pipe_name: String,
    max_clients: usize,
    max_non_admin_clients: usize,
    first_line_deadline: Duration,
    idle_timeout: Duration,
    name_taken_retry: Duration,
    name_taken_changed: Mutex<Option<PipeNameTakenFn>>,
    restart_failed: Mutex<Option<PipeRestartFailedFn>>,
    client_is_elevated: PipeClientIsElevatedFn,
    identify_client: PipeIdentifyClientFn,
    clients: AtomicUsize,
    non_admin_clients: AtomicUsize,
    refusing: AtomicUsize,
}

impl PipeServer {
    pub fn new(backend: Arc<dyn ServiceBackend>) -> Self {
        Self {
            backend,
            pipe_name: PIPE_NAME.to_string(),
            max_clients: MAX_CLIENTS_DEFAULT,
            max_non_admin_clients: MAX_NON_ADMIN_CLIENTS_DEFAULT,
            first_line_deadline: FIRST_LINE_DEADLINE_DEFAULT,
            idle_timeout: IDLE_TIMEOUT_DEFAULT,
            name_taken_retry: NAME_TAKEN_RETRY_DEFAULT,
            name_taken_changed: Mutex::new(None),
            restart_failed: Mutex::new(None),
            client_is_elevated: Arc::new(Self::is_client_elevated),
            identify_client: Arc::new(Self::identify_by_token),
            clients: AtomicUsize::new(0),
            non_admin_clients: AtomicUsize::new(0),
            refusing: AtomicUsize::new(0),
        }
    }

    pub fn backend(&self) -> &Arc<dyn ServiceBackend> {
        &self.backend
    }

    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// Tests serve on a pipe of their own so they never meet an installed service.
    pub fn with_pipe_name(mut self, pipe_name: impl Into<String>) -> Self {
        self.pipe_name = pipe_name.into();
        self
    }

    pub fn with_limits(mut self, max_clients: usize, max_non_admin_clients: usize) -> Self {
        self.max_clients = max_clients;
        self.max_non_admin_clients = max_non_admin_clients;
        self
    }

    pub fn with_first_line_deadline(mut self, deadline: Duration) -> Self {
        self.first_line_deadline = deadline;
        self
    }

    /// How long a connected client may stay quiet between requests before it's closed.
    pub fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = timeout;
        self
    }

    /// How long to wait between tries for the pipe's name while another program holds it.
    pub fn with_name_taken_retry(mut self, retry: Duration) -> Self {
        self.name_taken_retry = retry;
        self
    }

    /// Told why nothing can connect when another program holds the pipe's name, and `None` once
    /// the name is this service's.
    pub fn with_name_taken_changed(self, hook: PipeNameTakenFn) -> Self {
        *self.name_taken_changed.lock() = Some(hook);
        self
    }

    fn notify_name_taken(&self, reason: Option<&str>) {
        let hook = self.name_taken_changed.lock().clone();
        if let Some(hook) = hook {
            hook(reason);
        }
    }

    /// Told the message when the pipe server crashed and is about to be restarted.
    pub fn with_restart_failed(self, hook: PipeRestartFailedFn) -> Self {
        *self.restart_failed.lock() = Some(hook);
        self
    }

    fn notify_restart_failed(&self, message: &str) {
        let hook = self.restart_failed.lock().clone();
        if let Some(hook) = hook {
            hook(message);
        }
    }

    pub fn with_client_is_elevated(mut self, hook: PipeClientIsElevatedFn) -> Self {
        self.client_is_elevated = hook;
        self
    }

    pub fn with_identify_client(mut self, hook: PipeIdentifyClientFn) -> Self {
        self.identify_client = hook;
        self
    }

    /// Runs one command past the admin check and returns the JSON reply, mirroring the C#
    /// `ProcessCommandAsync(action, payload, ct)` used by tests and the UI.
    pub fn process_command(&self, action: &str, payload: &str) -> String {
        self.process_command_as(action, payload, true)
    }

    /// Runs one command with an explicit admin flag.
    pub fn process_command_as(&self, action: &str, payload: &str, is_admin: bool) -> String {
        let upper = action.to_ascii_uppercase();
        if let Some(refused) = self.backend.changes_refused() {
            if is_rule_change(&upper) {
                return Self::error_response(&refused);
            }
        }
        let track = self.backend.save_problems().map(|problems| problems.track());
        let response = match self.backend.execute_command(&upper, payload, is_admin) {
            Ok(response) => response,
            Err(error) => Self::error_response(&error.message),
        };
        match track {
            Some(track) => track.add_to(&response),
            None => response,
        }
    }

    /// `{"error": "..."}`, the one-line error reply both the pipe and tests expect.
    pub fn error_response(message: &str) -> String {
        let mut map = serde_json::Map::new();
        map.insert(
            "error".to_string(),
            serde_json::Value::String(message.to_string()),
        );
        serde_json::to_string(&serde_json::Value::Object(map))
            .unwrap_or_else(|_| "{\"error\":\"internal error\"}".to_string())
    }

    /// Claims the pipe name and starts serving clients in the background. Another program that
    /// holds the name keeps every client away, so it's said once and tried again until the name
    /// is free.
    pub fn start(self: &Arc<Self>) -> Result<PipeServerHandle, PipeError> {
        let stop = Arc::new(PipeStop::new().map_err(PipeError::CreateFailed)?);
        let server = self.clone();
        let thread_stop = stop.clone();
        let thread = std::thread::Builder::new()
            .name("OpenNetLimit.PipeServer".to_string())
            .spawn(move || server.serve_with_restart(thread_stop))
            .map_err(|e| PipeError::ThreadFailed(e.to_string()))?;
        Ok(PipeServerHandle {
            stop,
            thread: Mutex::new(Some(thread)),
        })
    }

    /// Runs the server and, if it crashes, logs the failure and restarts it with
    /// `RunPipeServer`'s exponential backoff (1, 2, 4, 8, 16, 30, 30, ... seconds) until the
    /// stop signal arrives.
    fn serve_with_restart(self: Arc<Self>, stop: Arc<PipeStop>) {
        let run_server = self.clone();
        let run_stop = stop.clone();
        let sleep_stop = stop.clone();
        let stopped_stop = stop.clone();
        let crash_server = self.clone();
        run_restart_loop(
            move || {
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run_server.clone().claim_and_accept(run_stop.clone())
                })) {
                    Ok(result) => result,
                    Err(payload) => Err(panic_message(payload)),
                }
            },
            move |delay| sleep_stop.wait(delay),
            move || stopped_stop.is_signaled(),
            move |attempt, delay, error| {
                let message = format!(
                    "IPC pipe server crashed (attempt {attempt}), restarting in {}ms: {error}",
                    delay.as_millis()
                );
                logging::error(&message);
                crash_server.notify_restart_failed(&format!(
                    "IPC pipe server crashed: {error}"
                ));
            },
        );
    }

    fn claim_and_accept(self: Arc<Self>, stop: Arc<PipeStop>) -> Result<(), String> {
        let mut taken = false;
        let first_handle = loop {
            if stop.is_signaled() {
                return Ok(());
            }
            match self.create_pipe(true) {
                Ok(handle) => {
                    if taken {
                        logging::info(format!(
                            "The pipe name {} is free again, so the app and onl can connect",
                            self.pipe_name
                        ));
                        self.notify_name_taken(None);
                    }
                    break handle;
                }
                Err(code) => {
                    if is_name_taken(code) {
                        if !taken {
                            taken = true;
                            let reason = format!(
                                "Another program, or another copy of this service, already uses the pipe name {}, so the app and onl can't connect to this one. Close it. This service tries again every {} seconds.",
                                self.pipe_name,
                                self.name_taken_retry.as_secs_f64()
                            );
                            logging::error(&reason);
                            self.notify_name_taken(Some(&reason));
                        }
                        if stop.wait(self.name_taken_retry) {
                            return Ok(());
                        }
                    } else {
                        // Any other failure is a crash of this attempt: the supervisor logs it
                        // and restarts with RunPipeServer's backoff instead of spinning here.
                        return Err(format!(
                            "couldn't open the IPC pipe {}: Windows error {code}",
                            self.pipe_name
                        ));
                    }
                }
            }
        };
        self.accept_loop(first_handle, stop);
        Ok(())
    }

    fn create_pipe(&self, first_instance: bool) -> Result<PipeHandle, u32> {
        let sddl = build_pipe_security_sddl();
        let sddl_wide = to_wide(OsStr::new(&sddl));
        let mut descriptor: *mut c_void = ptr::null_mut();
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if converted == 0 || descriptor.is_null() {
            return Err(unsafe { GetLastError() });
        }
        let attributes = SecurityAttributes {
            length: std::mem::size_of::<SecurityAttributes>() as u32,
            security_descriptor: descriptor,
            inherit_handle: 0,
        };
        let full_name = format!(r"\\.\pipe\{}", self.pipe_name);
        let name_wide = to_wide(OsStr::new(&full_name));
        let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
        if first_instance {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
        let handle = unsafe {
            CreateNamedPipeW(
                name_wide.as_ptr(),
                open_mode,
                pipe_mode,
                PIPE_UNLIMITED_INSTANCES,
                4096,
                4096,
                0,
                &attributes,
            )
        };
        let error = unsafe { GetLastError() };
        unsafe {
            LocalFree(descriptor);
        }
        if handle == INVALID_HANDLE_VALUE || handle == 0 {
            Err(if error != 0 { error } else { unsafe { GetLastError() } })
        } else {
            Ok(handle)
        }
    }

    fn accept_loop(self: Arc<Self>, first_handle: PipeHandle, stop: Arc<PipeStop>) {
        let mut pending_handle = Some(first_handle);
        loop {
            if stop.is_signaled() {
                if let Some(handle) = pending_handle.take() {
                    unsafe {
                        CloseHandle(handle);
                    }
                }
                break;
            }
            let handle = match pending_handle.take() {
                Some(handle) => handle,
                None => match self.create_pipe(false) {
                    Ok(handle) => handle,
                    Err(code) => {
                        if stop.is_signaled() {
                            break;
                        }
                        // A later instance that wouldn't open (out of resources for a moment) is
                        // retried; clients already being served still hold theirs.
                        logging::warn(format!(
                            "Couldn't open another IPC pipe instance (Windows error {code}), trying again"
                        ));
                        std::thread::sleep(Duration::from_secs(1));
                        continue;
                    }
                },
            };
            match connect_and_wait(handle, &stop) {
                ConnectOutcome::Connected => {}
                ConnectOutcome::Stopped => {
                    unsafe {
                        CloseHandle(handle);
                    }
                    break;
                }
                ConnectOutcome::Failed(code) => {
                    let _ = code;
                    unsafe {
                        CloseHandle(handle);
                    }
                    continue;
                }
            }

            let count = self.clients.fetch_add(1, Ordering::SeqCst) + 1;
            if count > self.max_clients {
                self.clients.fetch_sub(1, Ordering::SeqCst);
                self.refuse(handle, stop.clone());
                continue;
            }
            // Who a client is shows only after its first line, so its process says up front
            // whether it's elevated for slot accounting.
            let counted_non_admin = !(self.client_is_elevated)(handle);
            if counted_non_admin {
                let non_admin = self.non_admin_clients.fetch_add(1, Ordering::SeqCst) + 1;
                if non_admin > self.max_non_admin_clients {
                    self.non_admin_clients.fetch_sub(1, Ordering::SeqCst);
                    self.clients.fetch_sub(1, Ordering::SeqCst);
                    self.refuse(handle, stop.clone());
                    continue;
                }
            }
            let server = self.clone();
            let client_stop = stop.clone();
            let spawned = std::thread::Builder::new()
                .name("OpenNetLimit.PipeClient".to_string())
                .spawn(move || server.handle_client(handle, counted_non_admin, client_stop));
            if spawned.is_err() {
                unsafe {
                    CloseHandle(handle);
                }
                if counted_non_admin {
                    self.non_admin_clients.fetch_sub(1, Ordering::SeqCst);
                }
                self.clients.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }

    fn refuse(self: &Arc<Self>, handle: PipeHandle, stop: Arc<PipeStop>) {
        if self.refusing.fetch_add(1, Ordering::SeqCst) + 1 > MAX_REFUSING {
            self.refusing.fetch_sub(1, Ordering::SeqCst);
            unsafe {
                CloseHandle(handle);
            }
            return;
        }
        let server = self.clone();
        let spawned = std::thread::Builder::new()
            .name("OpenNetLimit.PipeRefuse".to_string())
            .spawn(move || {
                let mut connection = PipeConnection::new(handle, stop);
                let deadline = Some(Instant::now() + REFUSAL_DEADLINE);
                match connection.read_line(MAX_REQUEST_LINE_LENGTH, deadline) {
                    LineResult::Line(_) | LineResult::TooLong => {
                        connection.write_line(&PipeServer::error_response(
                            "busy: too many clients, try again shortly",
                        ));
                    }
                    _ => {}
                }
                drop(connection);
                server.refusing.fetch_sub(1, Ordering::SeqCst);
            });
        if spawned.is_err() {
            self.refusing.fetch_sub(1, Ordering::SeqCst);
            unsafe {
                CloseHandle(handle);
            }
        }
    }

    fn handle_client(
        self: Arc<Self>,
        handle: PipeHandle,
        counted_non_admin: bool,
        stop: Arc<PipeStop>,
    ) {
        let mut counted_non_admin = counted_non_admin;
        let mut client_identity = "unknown".to_string();
        let mut is_admin: Option<bool> = None;
        let mut connection = PipeConnection::new(handle, stop.clone());
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            loop {
                if stop.is_signaled() {
                    break;
                }
                let max_line = if counted_non_admin {
                    MAX_REQUEST_LINE_LENGTH
                } else {
                    MAX_ELEVATED_REQUEST_LINE_LENGTH
                };
                let line_result = if is_admin.is_none() {
                    connection.read_line(
                        max_line,
                        Some(Instant::now() + self.first_line_deadline),
                    )
                } else {
                    connection.read_line(max_line, Some(Instant::now() + self.idle_timeout))
                };
                let line = match line_result {
                    LineResult::Line(line) => line,
                    LineResult::Eof => break,
                    LineResult::Timeout => break,
                    LineResult::Stopped => break,
                    LineResult::TooLong => {
                        connection.write_line(&Self::error_response("request too large"));
                        break;
                    }
                    LineResult::Error => break,
                };

                // Windows only lets a pipe server read its client's token after reading data
                // from it, so identification happens after the first line.
                if is_admin.is_none() {
                    let (identity, admin) = (self.identify_client)(connection.handle);
                    client_identity = identity;
                    is_admin = Some(admin);
                    if admin && counted_non_admin {
                        self.non_admin_clients.fetch_sub(1, Ordering::SeqCst);
                        counted_non_admin = false;
                    } else if !admin && !counted_non_admin {
                        counted_non_admin = true;
                        let non_admin = self.non_admin_clients.fetch_add(1, Ordering::SeqCst) + 1;
                        if non_admin > self.max_non_admin_clients {
                            connection.write_line(&Self::error_response(
                                "busy: too many clients, try again shortly",
                            ));
                            break;
                        }
                    }
                }
                let admin = is_admin.unwrap_or(false);
                if line.trim().is_empty() {
                    connection.write_line(&Self::error_response("invalid request"));
                    continue;
                }
                let (action_raw, payload) = match line.split_once(' ') {
                    Some((action, payload)) => (action, payload),
                    None => (line.as_str(), ""),
                };
                let action = action_raw.to_ascii_uppercase();
                if !is_valid_command(&action) {
                    connection.write_line(&Self::error_response("unknown command"));
                    continue;
                }
                if requires_admin(&action) && !admin {
                    logging::warn(format!(
                        "Unauthorized mutation attempt by {client_identity}: {action}"
                    ));
                    connection.write_line(&Self::error_response("unauthorized: admin required"));
                    continue;
                }
                let response = self.process_command_as(&action, payload, admin);
                if !connection.write_line(&response) {
                    break;
                }
            }
        }));
        let _ = result;
        drop(connection);
        if counted_non_admin {
            self.non_admin_clients.fetch_sub(1, Ordering::SeqCst);
        }
        self.clients.fetch_sub(1, Ordering::SeqCst);
    }

    // ---- Win32 client identification ----

    pub fn client_process_id(pipe: PipeHandle) -> Option<u32> {
        let mut process_id = 0u32;
        if unsafe { GetNamedPipeClientProcessId(pipe, &mut process_id) } != 0 {
            Some(process_id)
        } else {
            None
        }
    }

    /// Whether the process at the other end of the pipe runs elevated as an administrator.
    pub fn is_client_elevated(pipe: PipeHandle) -> bool {
        let Some(process_id) = Self::client_process_id(pipe) else {
            return false;
        };
        let process = unsafe {
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process_id)
        };
        if process == 0 || process == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut token: PipeHandle = 0;
        let opened = unsafe { OpenProcessToken(process, TOKEN_QUERY | TOKEN_DUPLICATE, &mut token) };
        let result = if opened != 0 {
            check_token_is_admin(token)
        } else {
            false
        };
        if opened != 0 && token != 0 {
            unsafe {
                CloseHandle(token);
            }
        }
        unsafe {
            CloseHandle(process);
        }
        result
    }

    /// Who the client is and whether it's an administrator, read from its impersonation token
    /// after its first line. A token that can't be read leaves the client "unknown" and not an
    /// administrator.
    pub fn identify_by_token(pipe: PipeHandle) -> (String, bool) {
        if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
            return ("unknown".to_string(), false);
        }
        let mut token: PipeHandle = 0;
        let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) };
        unsafe {
            RevertToSelf();
        }
        if opened == 0 || token == 0 {
            return ("unknown".to_string(), false);
        }
        let identity = token_account_name(token).unwrap_or_else(|| "unknown".to_string());
        let admin = check_token_is_admin(token);
        unsafe {
            CloseHandle(token);
        }
        (identity, admin)
    }
}

fn is_rule_change(action: &str) -> bool {
    matches!(
        action,
        "ADD_RULE"
            | "REMOVE_RULE"
            | "UPDATE_RULE"
            | "IMPORT_RULES"
            | "ADD_ALERT_RULE"
            | "UPDATE_ALERT_RULE"
            | "REMOVE_ALERT_RULE"
            | "SET_PC_LIMIT"
            | "CHANGE_PC_LIMIT"
            | "SET_AUTO_PAUSE"
            | "ADD_PROFILE"
            | "USE_PROFILE"
            | "DELETE_PROFILE"
            | "SET_PROFILE_TRIGGERS"
            | "SET_HISTORY"
            | "SET_METERED_NETWORKS"
            | "SET_PROFILE_PC_LIMIT"
            | "RESTORE"
            | "PREVIEW_RESTORE"
    )
}

fn is_name_taken(code: u32) -> bool {
    code == ERROR_ACCESS_DENIED || code == ERROR_PIPE_BUSY
}

fn check_token_is_admin(token: PipeHandle) -> bool {
    let sid_text = to_wide(OsStr::new("S-1-5-32-544"));
    let mut sid: *mut c_void = ptr::null_mut();
    if unsafe { ConvertStringSidToSidW(sid_text.as_ptr(), &mut sid) } == 0 || sid.is_null() {
        return false;
    }
    let mut member = 0i32;
    let ok = unsafe { CheckTokenMembership(token, sid, &mut member) };
    unsafe {
        LocalFree(sid);
    }
    ok != 0 && member != 0
}

fn token_account_name(token: PipeHandle) -> Option<String> {
    let mut required = 0u32;
    let first = unsafe {
        GetTokenInformation(token, TOKEN_USER, ptr::null_mut(), 0, &mut required)
    };
    if first != 0 || required == 0 {
        return None;
    }
    if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER {
        return None;
    }
    let mut buffer = vec![0u64; (required as usize + 7) / 8];
    if unsafe {
        GetTokenInformation(
            token,
            TOKEN_USER,
            buffer.as_mut_ptr() as *mut c_void,
            required,
            &mut required,
        )
    } == 0
    {
        return None;
    }
    // TOKEN_USER starts with SID_AND_ATTRIBUTES { PSID Sid; DWORD Attributes; }.
    let sid = unsafe { *(buffer.as_ptr() as *const *mut c_void) };
    if sid.is_null() {
        return None;
    }
    let mut sid_string_ptr: *mut u16 = ptr::null_mut();
    let sid_ok = unsafe { ConvertSidToStringSidW(sid, &mut sid_string_ptr) };
    let sid_string = if sid_ok != 0 && !sid_string_ptr.is_null() {
        let value = unsafe {
            let mut len = 0usize;
            while *sid_string_ptr.add(len) != 0 {
                len += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(sid_string_ptr, len))
        };
        unsafe {
            LocalFree(sid_string_ptr as *mut c_void);
        }
        value
    } else {
        return None;
    };

    // Look up the account name as the service, never as the client.
    let mut name_len = 0u32;
    let mut domain_len = 0u32;
    let mut sid_type = 0i32;
    unsafe {
        LookupAccountSidW(
            ptr::null(),
            sid,
            ptr::null_mut(),
            &mut name_len,
            ptr::null_mut(),
            &mut domain_len,
            &mut sid_type,
        );
    }
    if name_len == 0 {
        return Some(sid_string);
    }
    let mut name = vec![0u16; name_len as usize + 1];
    let mut domain = vec![0u16; domain_len as usize + 1];
    let mut name_len2 = name.len() as u32;
    let mut domain_len2 = domain.len() as u32;
    let looked_up = unsafe {
        LookupAccountSidW(
            ptr::null(),
            sid,
            name.as_mut_ptr(),
            &mut name_len2,
            domain.as_mut_ptr(),
            &mut domain_len2,
            &mut sid_type,
        )
    };
    if looked_up == 0 {
        return Some(sid_string);
    }
    name.truncate(name_len2 as usize);
    domain.truncate(domain_len2 as usize);
    let name_string = wide_to_string(&name);
    let domain_string = wide_to_string(&domain);
    if domain_string.is_empty() {
        Some(name_string)
    } else {
        Some(format!("{domain_string}\\{name_string}"))
    }
}

fn current_user_sid_string() -> Option<String> {
    let mut token: PipeHandle = 0;
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 || token == 0 {
        return None;
    }
    let result = (|| {
        let mut required = 0u32;
        unsafe {
            GetTokenInformation(token, TOKEN_USER, ptr::null_mut(), 0, &mut required);
        }
        if required == 0 {
            return None;
        }
        let mut buffer = vec![0u64; (required as usize + 7) / 8];
        if unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER,
                buffer.as_mut_ptr() as *mut c_void,
                required,
                &mut required,
            )
        } == 0
        {
            return None;
        }
        let sid = unsafe { *(buffer.as_ptr() as *const *mut c_void) };
        if sid.is_null() {
            return None;
        }
        let mut sid_string_ptr: *mut u16 = ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(sid, &mut sid_string_ptr) } == 0 || sid_string_ptr.is_null() {
            return None;
        }
        let value = unsafe {
            let mut len = 0usize;
            while *sid_string_ptr.add(len) != 0 {
                len += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(sid_string_ptr, len))
        };
        unsafe {
            LocalFree(sid_string_ptr as *mut c_void);
        }
        Some(value)
    })();
    unsafe {
        CloseHandle(token);
    }
    result
}

/// SDDL DACL matching `PipeServer.BuildPipeSecurity`: Administrators and the service account
/// full control, Builtin Users read/write (never CreateNewInstance).
fn build_pipe_security_sddl() -> String {
    match current_user_sid_string() {
        Some(sid) => format!("D:P(A;;GA;;;BA)(A;;GA;;;{sid})(A;;GRGW;;;BU)"),
        None => "D:P(A;;GA;;;BA)(A;;GRGW;;;BU)".to_string(),
    }
}

enum ConnectOutcome {
    Connected,
    Stopped,
    Failed(u32),
}

fn connect_and_wait(handle: PipeHandle, stop: &PipeStop) -> ConnectOutcome {
    let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if event == 0 || event == INVALID_HANDLE_VALUE {
        return ConnectOutcome::Failed(unsafe { GetLastError() });
    }
    let mut overlapped = Overlapped::new(event);
    let result = (|| {
        let ok = unsafe { ConnectNamedPipe(handle, &mut overlapped) };
        if ok != 0 {
            return ConnectOutcome::Connected;
        }
        let error = unsafe { GetLastError() };
        if error == ERROR_PIPE_CONNECTED {
            return ConnectOutcome::Connected;
        }
        if error != ERROR_IO_PENDING {
            return ConnectOutcome::Failed(error);
        }
        let handles = [event, stop.event];
        let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
        if wait == WAIT_OBJECT_0 {
            let mut transferred = 0u32;
            if unsafe { GetOverlappedResult(handle, &mut overlapped, &mut transferred, 0) } != 0 {
                ConnectOutcome::Connected
            } else {
                let error = unsafe { GetLastError() };
                if error == ERROR_PIPE_CONNECTED {
                    ConnectOutcome::Connected
                } else {
                    ConnectOutcome::Failed(error)
                }
            }
        } else if wait == WAIT_OBJECT_0 + 1 {
            unsafe {
                CancelIoEx(handle, &mut overlapped);
            }
            let mut transferred = 0u32;
            unsafe {
                GetOverlappedResult(handle, &mut overlapped, &mut transferred, 1);
            }
            ConnectOutcome::Stopped
        } else {
            let error = if wait == WAIT_FAILED {
                unsafe { GetLastError() }
            } else {
                0
            };
            ConnectOutcome::Failed(error)
        }
    })();
    unsafe {
        CloseHandle(event);
    }
    result
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum IoErr {
    Timeout,
    Stopped,
    Closed,
    Error(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LineResult {
    Line(String),
    Eof,
    TooLong,
    Timeout,
    Stopped,
    Error,
}

/// One server-side pipe connection with buffered, overlapped line reads and writes.
struct PipeConnection {
    handle: PipeHandle,
    io_event: PipeHandle,
    stop: Arc<PipeStop>,
    buffer: Vec<u8>,
    pos: usize,
}

impl PipeConnection {
    fn new(handle: PipeHandle, stop: Arc<PipeStop>) -> Self {
        let io_event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        Self {
            handle,
            io_event,
            stop,
            buffer: Vec::new(),
            pos: 0,
        }
    }

    fn read_io(&mut self, buf: &mut [u8], deadline: Option<Instant>) -> Result<usize, IoErr> {
        unsafe {
            ResetEvent(self.io_event);
        }
        let mut overlapped = Overlapped::new(self.io_event);
        let mut transferred = 0u32;
        let ok = unsafe {
            ReadFile(
                self.handle,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut transferred,
                &mut overlapped,
            )
        };
        if ok != 0 {
            return Ok(transferred as usize);
        }
        let error = unsafe { GetLastError() };
        if error != ERROR_IO_PENDING {
            return Err(map_pipe_error(error));
        }
        let wait_ms = deadline
            .map(|d| {
                d.saturating_duration_since(Instant::now())
                    .as_millis()
                    .min(u32::MAX as u128) as u32
            })
            .unwrap_or(INFINITE);
        let handles = [self.io_event, self.stop.event];
        let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, wait_ms) };
        match wait {
            WAIT_OBJECT_0 => {
                let mut done = 0u32;
                if unsafe { GetOverlappedResult(self.handle, &mut overlapped, &mut done, 0) } != 0 {
                    Ok(done as usize)
                } else {
                    Err(map_pipe_error(unsafe { GetLastError() }))
                }
            }
            WAIT_OBJECT_0_PLUS_1 => {
                cancel_and_reap(self.handle, &mut overlapped);
                Err(IoErr::Stopped)
            }
            WAIT_TIMEOUT => {
                cancel_and_reap(self.handle, &mut overlapped);
                Err(IoErr::Timeout)
            }
            _ => Err(IoErr::Error(unsafe { GetLastError() })),
        }
    }

    fn write_io(&mut self, data: &[u8], deadline: Option<Instant>) -> Result<usize, IoErr> {
        unsafe {
            ResetEvent(self.io_event);
        }
        let mut overlapped = Overlapped::new(self.io_event);
        let mut transferred = 0u32;
        let ok = unsafe {
            WriteFile(
                self.handle,
                data.as_ptr() as *const c_void,
                data.len() as u32,
                &mut transferred,
                &mut overlapped,
            )
        };
        if ok != 0 {
            return Ok(transferred as usize);
        }
        let error = unsafe { GetLastError() };
        if error != ERROR_IO_PENDING {
            return Err(map_pipe_error(error));
        }
        let wait_ms = deadline
            .map(|d| {
                d.saturating_duration_since(Instant::now())
                    .as_millis()
                    .min(u32::MAX as u128) as u32
            })
            .unwrap_or(INFINITE);
        let handles = [self.io_event, self.stop.event];
        let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, wait_ms) };
        match wait {
            WAIT_OBJECT_0 => {
                let mut done = 0u32;
                if unsafe { GetOverlappedResult(self.handle, &mut overlapped, &mut done, 0) } != 0 {
                    Ok(done as usize)
                } else {
                    Err(map_pipe_error(unsafe { GetLastError() }))
                }
            }
            WAIT_OBJECT_0_PLUS_1 => {
                cancel_and_reap(self.handle, &mut overlapped);
                Err(IoErr::Stopped)
            }
            WAIT_TIMEOUT => {
                cancel_and_reap(self.handle, &mut overlapped);
                Err(IoErr::Timeout)
            }
            _ => Err(IoErr::Error(unsafe { GetLastError() })),
        }
    }

    fn next_byte(&mut self, deadline: Option<Instant>) -> Result<Option<u8>, IoErr> {
        if self.pos < self.buffer.len() {
            let byte = self.buffer[self.pos];
            self.pos += 1;
            return Ok(Some(byte));
        }
        self.buffer.clear();
        self.pos = 0;
        let mut chunk = [0u8; 4096];
        let read = self.read_io(&mut chunk, deadline)?;
        if read == 0 {
            return Ok(None);
        }
        self.buffer.extend_from_slice(&chunk[..read]);
        self.pos = 1;
        Ok(Some(chunk[0]))
    }

    /// Byte-wise equivalent of `PipeServer.ReadLineBoundedAsync`: caps the buffered line at
    /// `max_len` bytes, strips CR before LF and allows a trailing CR at exactly the limit.
    fn read_line(&mut self, max_len: usize, deadline: Option<Instant>) -> LineResult {
        let mut line: Vec<u8> = Vec::new();
        let mut saw_any = false;
        loop {
            match self.next_byte(deadline) {
                Ok(None) => {
                    return if saw_any {
                        LineResult::Line(String::from_utf8_lossy(&line).into_owned())
                    } else {
                        LineResult::Eof
                    };
                }
                Err(IoErr::Closed) => {
                    return if saw_any {
                        LineResult::Line(String::from_utf8_lossy(&line).into_owned())
                    } else {
                        LineResult::Eof
                    };
                }
                Err(IoErr::Timeout) => return LineResult::Timeout,
                Err(IoErr::Stopped) => return LineResult::Stopped,
                Err(IoErr::Error(_)) => return LineResult::Error,
                Ok(Some(ch)) => {
                    saw_any = true;
                    if ch == b'\n' {
                        if line.last() == Some(&b'\r') {
                            line.pop();
                        }
                        return LineResult::Line(String::from_utf8_lossy(&line).into_owned());
                    }
                    if line.len() >= max_len {
                        if ch == b'\r' && line.len() == max_len {
                            match self.next_byte(deadline) {
                                Ok(None) | Ok(Some(b'\n')) | Err(IoErr::Closed) => {
                                    return LineResult::Line(
                                        String::from_utf8_lossy(&line).into_owned(),
                                    );
                                }
                                Err(IoErr::Timeout) => return LineResult::Timeout,
                                Err(IoErr::Stopped) => return LineResult::Stopped,
                                Err(IoErr::Error(_)) => return LineResult::Error,
                                Ok(Some(_)) => return LineResult::TooLong,
                            }
                        }
                        return LineResult::TooLong;
                    }
                    line.push(ch);
                }
            }
        }
    }

    fn write_line(&mut self, text: &str) -> bool {
        let mut wire = Vec::with_capacity(text.len() + 2);
        wire.extend_from_slice(text.as_bytes());
        wire.extend_from_slice(b"\r\n");
        let mut offset = 0usize;
        loop {
            if offset >= wire.len() {
                return true;
            }
            let deadline = Some(Instant::now() + WRITE_DEADLINE);
            match self.write_io(&wire[offset..], deadline) {
                Ok(0) => return false,
                Ok(n) => offset += n,
                Err(_) => return false,
            }
        }
    }
}

impl Drop for PipeConnection {
    fn drop(&mut self) {
        unsafe {
            if self.io_event != 0 && self.io_event != INVALID_HANDLE_VALUE {
                CloseHandle(self.io_event);
            }
            if self.handle != 0 && self.handle != INVALID_HANDLE_VALUE {
                CloseHandle(self.handle);
            }
        }
    }
}

fn cancel_and_reap(handle: PipeHandle, overlapped: &mut Overlapped) {
    unsafe {
        CancelIoEx(handle, overlapped);
    }
    let mut done = 0u32;
    unsafe {
        GetOverlappedResult(handle, overlapped, &mut done, 1);
    }
}

fn map_pipe_error(error: u32) -> IoErr {
    match error {
        ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED | 38 /* ERROR_HANDLE_EOF */ => {
            IoErr::Closed
        }
        _ => IoErr::Error(error),
    }
}

fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_string()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "unknown panic".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_backoff_matches_upstream_schedule() {
        let expected = [
            Duration::from_secs(1),
            Duration::from_secs(2),
            Duration::from_secs(4),
            Duration::from_secs(8),
            Duration::from_secs(16),
            Duration::from_secs(30),
            Duration::from_secs(30),
            Duration::from_secs(30),
        ];
        for (index, expected_delay) in expected.iter().enumerate() {
            let failures = (index + 1) as u32;
            assert_eq!(pipe_restart_delay(failures), *expected_delay, "failure {failures}");
        }
        assert_eq!(pipe_restart_delay(0), Duration::from_secs(1));
        assert_eq!(pipe_restart_delay(u32::MAX), Duration::from_secs(30));
    }

    #[test]
    fn restart_loop_retries_with_backoff_until_a_run_succeeds() {
        let mut attempts = 0u32;
        let mut sleeps = Vec::new();
        let mut crashes = Vec::new();
        run_restart_loop(
            || {
                attempts += 1;
                if attempts <= 7 {
                    Err(format!("boom {attempts}"))
                } else {
                    Ok(())
                }
            },
            |delay| {
                sleeps.push(delay);
                false
            },
            || false,
            |attempt, delay, error| crashes.push((attempt, delay, error.to_string())),
        );
        assert_eq!(attempts, 8, "seven crashes and then a successful run");
        assert_eq!(
            sleeps,
            vec![
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_secs(4),
                Duration::from_secs(8),
                Duration::from_secs(16),
                Duration::from_secs(30),
                Duration::from_secs(30),
            ]
        );
        let attempts_reported: Vec<u32> = crashes.iter().map(|(attempt, _, _)| *attempt).collect();
        assert_eq!(attempts_reported, vec![1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(crashes[0].2, "boom 1");
        assert_eq!(crashes[6].1, Duration::from_secs(30));
    }

    #[test]
    fn restart_loop_keeps_retrying_after_many_failures_capped_at_thirty_seconds() {
        let mut attempts = 0u32;
        let mut sleeps = Vec::new();
        run_restart_loop(
            || {
                attempts += 1;
                Err(format!("crash {attempts}"))
            },
            |delay| {
                sleeps.push(delay);
                sleeps.len() >= 10
            },
            || false,
            |_, _, _| {},
        );
        assert_eq!(attempts, 10);
        assert_eq!(sleeps.len(), 10);
        assert_eq!(sleeps[0], Duration::from_secs(1));
        assert!(sleeps[5..].iter().all(|delay| *delay == Duration::from_secs(30)));
    }

    #[test]
    fn restart_loop_stops_when_cancelled_during_backoff_or_before_start() {
        let mut attempts = 0u32;
        let mut sleeps = Vec::new();
        run_restart_loop(
            || {
                attempts += 1;
                Err("crash".to_string())
            },
            |delay| {
                sleeps.push(delay);
                sleeps.len() >= 2
            },
            || false,
            |_, _, _| {},
        );
        assert_eq!(attempts, 2);
        assert_eq!(sleeps, vec![Duration::from_secs(1), Duration::from_secs(2)]);

        let mut started = false;
        run_restart_loop(
            || {
                started = true;
                Ok(())
            },
            |_| false,
            || true,
            |_, _, _| panic!("never runs"),
        );
        assert!(!started);
    }

    #[test]
    fn restart_loop_normal_exit_does_not_retry() {
        let mut attempts = 0u32;
        let mut crashes = 0u32;
        run_restart_loop(
            || {
                attempts += 1;
                Ok(())
            },
            |_| panic!("no sleep on a clean stop"),
            || false,
            |_, _, _| crashes += 1,
        );
        assert_eq!(attempts, 1);
        assert_eq!(crashes, 0);
    }

    #[test]
    fn panic_payloads_become_readable_errors() {
        let from_str: Box<dyn std::any::Any + Send> = Box::new("str panic");
        assert_eq!(panic_message(from_str), "str panic");
        let from_string: Box<dyn std::any::Any + Send> = Box::new(String::from("string panic"));
        assert_eq!(panic_message(from_string), "string panic");
        let from_int: Box<dyn std::any::Any + Send> = Box::new(42u32);
        assert_eq!(panic_message(from_int), "unknown panic");
    }
}
