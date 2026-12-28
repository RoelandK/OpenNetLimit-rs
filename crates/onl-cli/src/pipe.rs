//! Raw Win32 named-pipe client, framing-compatible with the C# `NamedPipeClientStream` transport:
//! one UTF-8 command line (`\r\n` terminated) written to `\\.\pipe\<name>`, one line read back.
//!
//! The client opens the pipe with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` so the
//! service can identify the caller without being able to act as it (matching
//! `TokenImpersonationLevel.Identification` in `LocalPipeTransport.cs`).

use std::ffi::c_void;
use std::time::{Duration, Instant};

type Handle = *mut c_void;
const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
const NULL: Handle = std::ptr::null_mut();

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 3;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
const INFINITE: u32 = 0xFFFF_FFFF;
const WAIT_OBJECT_0: u32 = 0;

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PATH_NOT_FOUND: u32 = 3;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_BROKEN_PIPE: u32 = 109;
const ERROR_PIPE_BUSY: u32 = 231;
const ERROR_PIPE_NOT_CONNECTED: u32 = 233;
const ERROR_MORE_DATA: u32 = 234;
const ERROR_NO_DATA: u32 = 232;
const ERROR_IO_PENDING: u32 = 997;

const E_TIMEOUT: u32 = 0xFFFF_FFFE;

#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    h_event: Handle,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateFileW(
        lp_file_name: *const u16,
        dw_desired_access: u32,
        dw_share_mode: u32,
        lp_security_attributes: *mut c_void,
        dw_creation_disposition: u32,
        dw_flags_and_attributes: u32,
        h_template_file: Handle,
    ) -> Handle;
    fn WaitNamedPipeW(lp_name: *const u16, n_time_out: u32) -> i32;
    fn CreateEventW(
        lp_event_attributes: *mut c_void,
        b_manual_reset: i32,
        b_initial_state: i32,
        lp_name: *const u16,
    ) -> Handle;
    fn WaitForSingleObject(h_handle: Handle, dw_milliseconds: u32) -> u32;
    fn GetOverlappedResult(
        h_file: Handle,
        lp_overlapped: *mut Overlapped,
        lp_number_of_bytes_transferred: *mut u32,
        b_wait: i32,
    ) -> i32;
    fn WriteFile(
        h_file: Handle,
        lp_buffer: *const u8,
        n_number_of_bytes_to_write: u32,
        lp_number_of_bytes_written: *mut u32,
        lp_overlapped: *mut Overlapped,
    ) -> i32;
    fn ReadFile(
        h_file: Handle,
        lp_buffer: *mut u8,
        n_number_of_bytes_to_read: u32,
        lp_number_of_bytes_read: *mut u32,
        lp_overlapped: *mut Overlapped,
    ) -> i32;
    fn CancelIoEx(h_file: Handle, lp_overlapped: *mut Overlapped) -> i32;
    fn ResetEvent(h_event: Handle) -> i32;
    fn CloseHandle(h_object: Handle) -> i32;
    fn GetLastError() -> u32;
    fn Sleep(dw_milliseconds: u32);
}

/// Keeps a kernel handle and closes it on drop.
struct OwnedHandle(Handle);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Why a pipe request couldn't be answered. Every variant is "unreachable" for the transport's
/// fallback rules (they mirror `IOException`, `TimeoutException` and `UnauthorizedAccessException`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipeError {
    /// The pipe couldn't be opened within the connect timeout (`TimeoutException`).
    ConnectTimeout,
    /// The service accepted the command but didn't reply in time (`TimeoutException`).
    ReplyTimeout(Duration),
    /// The service closed the pipe without writing a reply (`IOException`).
    Closed,
    /// Windows refused access to the pipe (`UnauthorizedAccessException`).
    AccessDenied,
    /// Any other Win32 failure (`IOException`).
    Io(String),
}

impl PipeError {
    /// The exception message the C# client surfaces for this failure.
    pub fn message(&self) -> String {
        match self {
            PipeError::ConnectTimeout => "The operation has timed out.".to_string(),
            PipeError::ReplyTimeout(timeout) => format!(
                "The OpenNetLimit-RS service didn't answer within {:.0} seconds.",
                timeout.as_secs_f64()
            ),
            PipeError::Closed => {
                "The OpenNetLimit-RS service closed the pipe without replying.".to_string()
            }
            PipeError::AccessDenied => "Access to the path is denied.".to_string(),
            PipeError::Io(message) => message.clone(),
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn remaining_ms(deadline: Instant) -> u32 {
    let now = Instant::now();
    if now >= deadline {
        return 0;
    }
    let millis = deadline.duration_since(now).as_millis();
    millis.min(u32::MAX as u128) as u32
}

/// Opens `\\.\pipe\<pipe_name>` as an overlapped, identification-level client.
fn connect(pipe_name: &str, connect_timeout_ms: u32) -> Result<OwnedHandle, PipeError> {
    let full = wide(&format!(r"\\.\pipe\{pipe_name}"));
    let deadline = Instant::now() + Duration::from_millis(connect_timeout_ms as u64);
    let flags = FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;
    loop {
        let handle = unsafe {
            CreateFileW(
                full.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                NULL,
                OPEN_EXISTING,
                flags,
                NULL,
            )
        };
        if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
            return Ok(OwnedHandle(handle));
        }
        let err = unsafe { GetLastError() };
        match err {
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_PIPE_BUSY => {
                let remaining = remaining_ms(deadline);
                if remaining == 0 {
                    return Err(PipeError::ConnectTimeout);
                }
                if err == ERROR_PIPE_BUSY {
                    // Waits for a free instance, up to the remaining connect time.
                    let before = Instant::now();
                    let ok = unsafe { WaitNamedPipeW(full.as_ptr(), remaining) };
                    if ok == 0 {
                        let wait_err = unsafe { GetLastError() };
                        if wait_err != 0 && wait_err != 121 {
                            // 121 = ERROR_SEM_TIMEOUT
                            return Err(PipeError::Io(format!(
                                "The pipe operation failed (error {wait_err})."
                            )));
                        }
                    }
                    if Instant::now() == before && remaining_ms(deadline) == 0 {
                        return Err(PipeError::ConnectTimeout);
                    }
                    // A zero-millisecond wait that succeeded (or a spurious wake) still has to
                    // retry CreateFile; loop.
                } else {
                    unsafe {
                        Sleep(remaining.min(20));
                    }
                }
            }
            ERROR_ACCESS_DENIED => return Err(PipeError::AccessDenied),
            other => {
                return Err(PipeError::Io(format!(
                    "The pipe operation failed (error {other})."
                )))
            }
        }
    }
}

/// Runs one overlapped operation to completion or timeout.
fn wait_overlapped(
    handle: Handle,
    event: Handle,
    ov: &mut Overlapped,
    deadline: Instant,
) -> Result<u32, u32> {
    let remaining = remaining_ms(deadline);
    if remaining == 0 {
        return Err(E_TIMEOUT);
    }
    let wait = unsafe { WaitForSingleObject(event, remaining) };
    if wait == WAIT_OBJECT_0 {
        let mut n = 0u32;
        let ok = unsafe { GetOverlappedResult(handle, ov, &mut n, 0) };
        if ok != 0 {
            Ok(n)
        } else {
            Err(unsafe { GetLastError() })
        }
    } else {
        // WAIT_TIMEOUT (258) or a wait failure: cancel the I/O and wait for it to unwind so the
        // buffer is no longer in use when this function returns.
        unsafe {
            CancelIoEx(handle, ov);
            WaitForSingleObject(event, INFINITE);
            let mut n = 0u32;
            GetOverlappedResult(handle, ov, &mut n, 0);
        }
        Err(E_TIMEOUT)
    }
}

fn write_all(handle: Handle, event: Handle, data: &[u8], deadline: Instant) -> Result<(), u32> {
    let mut written_total = 0usize;
    while written_total < data.len() {
        let remaining = remaining_ms(deadline);
        if remaining == 0 {
            return Err(E_TIMEOUT);
        }
        let mut ov: Overlapped = unsafe { std::mem::zeroed() };
        ov.h_event = event;
        unsafe {
            ResetEvent(event);
        }
        let mut n = 0u32;
        let ok = unsafe {
            WriteFile(
                handle,
                data[written_total..].as_ptr(),
                (data.len() - written_total) as u32,
                &mut n,
                &mut ov,
            )
        };
        let wrote = if ok != 0 {
            n
        } else {
            let err = unsafe { GetLastError() };
            if err == ERROR_IO_PENDING {
                wait_overlapped(handle, event, &mut ov, deadline)?
            } else {
                return Err(err);
            }
        };
        if wrote == 0 {
            return Err(ERROR_BROKEN_PIPE);
        }
        written_total += wrote as usize;
    }
    Ok(())
}

fn read_chunk(
    handle: Handle,
    event: Handle,
    buf: &mut [u8],
    deadline: Instant,
) -> Result<usize, u32> {
    let mut ov: Overlapped = unsafe { std::mem::zeroed() };
    ov.h_event = event;
    unsafe {
        ResetEvent(event);
    }
    let mut n = 0u32;
    let ok = unsafe {
        ReadFile(
            handle,
            buf.as_mut_ptr(),
            buf.len() as u32,
            &mut n,
            &mut ov,
        )
    };
    if ok != 0 {
        return Ok(n as usize);
    }
    let err = unsafe { GetLastError() };
    match err {
        ERROR_IO_PENDING => wait_overlapped(handle, event, &mut ov, deadline).map(|n| n as usize),
        ERROR_MORE_DATA => {
            let mut n = 0u32;
            let got = unsafe { GetOverlappedResult(handle, &mut ov, &mut n, 0) };
            if got != 0 {
                Ok(n as usize)
            } else {
                Err(unsafe { GetLastError() })
            }
        }
        other => Err(other),
    }
}

/// Sends one command line and reads the service's one-line reply (without the line ending).
pub fn send_line(
    command: &str,
    pipe_name: &str,
    connect_timeout_ms: u32,
    reply_timeout: Duration,
) -> Result<String, PipeError> {
    let handle = connect(pipe_name, connect_timeout_ms)?;
    let event = OwnedHandle(unsafe { CreateEventW(NULL, 1, 0, std::ptr::null()) });
    if event.0.is_null() {
        return Err(PipeError::Io(format!(
            "The pipe operation failed (error {}).",
            unsafe { GetLastError() }
        )));
    }

    // StreamWriter.WriteLine on Windows writes CRLF.
    let mut line = command.as_bytes().to_vec();
    line.extend_from_slice(b"\r\n");
    let write_deadline = Instant::now() + reply_timeout;
    if let Err(err) = write_all(handle.0, event.0, &line, write_deadline) {
        return Err(if err == E_TIMEOUT {
            PipeError::ReplyTimeout(reply_timeout)
        } else {
            PipeError::Io(format!("The pipe operation failed (error {err})."))
        });
    }

    let read_deadline = Instant::now() + reply_timeout;
    let mut received: Vec<u8> = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if received.contains(&b'\n') {
            break;
        }
        match read_chunk(handle.0, event.0, &mut buf, read_deadline) {
            Ok(0) => {
                if received.is_empty() {
                    return Err(PipeError::Closed);
                }
                break;
            }
            Ok(n) => received.extend_from_slice(&buf[..n]),
            Err(E_TIMEOUT) => return Err(PipeError::ReplyTimeout(reply_timeout)),
            Err(ERROR_BROKEN_PIPE) | Err(ERROR_PIPE_NOT_CONNECTED) | Err(ERROR_NO_DATA) => {
                if received.is_empty() {
                    return Err(PipeError::Closed);
                }
                break;
            }
            Err(other) => {
                return Err(PipeError::Io(format!(
                    "The pipe operation failed (error {other})."
                )))
            }
        }
    }

    if let Some(pos) = received.iter().position(|&b| b == b'\n') {
        received.truncate(pos);
    }
    if received.last() == Some(&b'\r') {
        received.pop();
    }
    let mut text = String::from_utf8_lossy(&received).into_owned();
    if let Some(stripped) = text.strip_prefix('\u{feff}') {
        text = stripped.to_string();
    }
    Ok(text)
}

#[cfg(test)]
pub(crate) mod test_server {
    //! A tiny synchronous named-pipe server for transport tests.
    use super::*;

    const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
    const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
    const PIPE_WAIT: u32 = 0x0000_0000;
    const PIPE_UNLIMITED_INSTANCES: u32 = 255;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateNamedPipeW(
            lp_name: *const u16,
            dw_open_mode: u32,
            dw_pipe_mode: u32,
            n_max_instances: u32,
            n_out_buffer_size: u32,
            n_in_buffer_size: u32,
            n_default_time_out: u32,
            lp_security_attributes: *mut c_void,
        ) -> Handle;
        fn ConnectNamedPipe(h_named_pipe: Handle, lp_overlapped: *mut c_void) -> i32;
        fn DisconnectNamedPipe(h_named_pipe: Handle) -> i32;
        fn FlushFileBuffers(h_file: Handle) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// One accepted client connection on a test pipe.
    pub struct TestPipeConnection {
        handle: Handle,
        buffer: Vec<u8>,
    }

    impl TestPipeConnection {
        /// Reads one LF/CRLF-terminated line from the client.
        pub fn read_line(&mut self) -> Option<String> {
            loop {
                if let Some(pos) = self.buffer.iter().position(|&b| b == b'\n') {
                    let mut line: Vec<u8> = self.buffer.drain(..=pos).collect();
                    line.pop();
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    return Some(String::from_utf8_lossy(&line).into_owned());
                }
                let mut buf = [0u8; 1024];
                let mut n = 0u32;
                let ok = unsafe { ReadFile(self.handle, buf.as_mut_ptr(), buf.len() as u32, &mut n, std::ptr::null_mut()) };
                if ok == 0 || n == 0 {
                    if self.buffer.is_empty() {
                        return None;
                    }
                    let line = std::mem::take(&mut self.buffer);
                    return Some(String::from_utf8_lossy(&line).trim_end_matches('\r').to_string());
                }
                self.buffer.extend_from_slice(&buf[..n as usize]);
            }
        }

        /// Writes a reply line the way `StreamWriter.WriteLine` does (CRLF).
        pub fn write_line(&self, text: &str) {
            let mut bytes = text.as_bytes().to_vec();
            bytes.extend_from_slice(b"\r\n");
            let mut written = 0u32;
            unsafe {
                WriteFile(self.handle, bytes.as_ptr(), bytes.len() as u32, &mut written, std::ptr::null_mut());
                FlushFileBuffers(self.handle);
            }
        }

        /// Runs `f` while impersonating this pipe's client and returns the client's token
        /// impersonation level (1 = Identification, 2 = Impersonation).
        pub fn client_impersonation_level(&self) -> Option<u32> {
            #[link(name = "advapi32")]
            extern "system" {
                fn ImpersonateNamedPipeClient(h_named_pipe: Handle) -> i32;
                fn OpenThreadToken(
                    thread_handle: Handle,
                    desired_access: u32,
                    open_as_self: i32,
                    token_handle: *mut Handle,
                ) -> i32;
                fn GetTokenInformation(
                    token_handle: Handle,
                    token_information_class: u32,
                    token_information: *mut c_void,
                    token_information_length: u32,
                    return_length: *mut u32,
                ) -> i32;
                fn RevertToSelf() -> i32;
                fn GetCurrentThread() -> Handle;
            }
            const TOKEN_QUERY: u32 = 0x0008;
            const TOKEN_IMPERSONATION_LEVEL_CLASS: u32 = 14; // TokenImpersonationLevel
            unsafe {
                if ImpersonateNamedPipeClient(self.handle) == 0 {
                    return None;
                }
                let mut token: Handle = std::ptr::null_mut();
                let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token);
                let mut level: u32 = 0;
                let mut returned = 0u32;
                let mut ok = false;
                if opened != 0 {
                    ok = GetTokenInformation(
                        token,
                        TOKEN_IMPERSONATION_LEVEL_CLASS,
                        &mut level as *mut u32 as *mut c_void,
                        4,
                        &mut returned,
                    ) != 0;
                    CloseHandle(token);
                }
                RevertToSelf();
                if ok {
                    Some(level)
                } else {
                    None
                }
            }
        }
    }

    impl Drop for TestPipeConnection {
        fn drop(&mut self) {
            unsafe {
                FlushFileBuffers(self.handle);
                DisconnectNamedPipe(self.handle);
                CloseHandle(self.handle);
            }
        }
    }

    /// Creates and listens on a unique test pipe, handing each accepted connection to `serve`.
    /// Returns the pipe name.
    pub fn start<F>(pipe_name: &str, serve: F) -> std::thread::JoinHandle<()>
    where
        F: FnOnce(TestPipeConnection) + Send + 'static,
    {
        let name = wide(&format!(r"\\.\pipe\{pipe_name}"));
        let ready = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let ready_thread = ready.clone();
        let join = std::thread::spawn(move || {
            let handle = unsafe {
                CreateNamedPipeW(
                    name.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    PIPE_UNLIMITED_INSTANCES,
                    4096,
                    4096,
                    0,
                    std::ptr::null_mut(),
                )
            };
            {
                let (lock, cv) = &*ready_thread;
                *lock.lock().unwrap() = true;
                cv.notify_all();
            }
            if handle == INVALID_HANDLE_VALUE {
                return;
            }
            let connected = unsafe { ConnectNamedPipe(handle, std::ptr::null_mut()) };
            // ERROR_PIPE_CONNECTED (535): the client connected before ConnectNamedPipe ran.
            if connected != 0 || unsafe { GetLastError() } == 535 {
                let conn = TestPipeConnection {
                    handle,
                    buffer: Vec::new(),
                };
                serve(conn);
            } else {
                unsafe {
                    CloseHandle(handle);
                }
            }
        });
        // Wait until the pipe instance exists so the client doesn't race the server thread.
        let (lock, cv) = &*ready;
        let mut started = lock.lock().unwrap();
        while !*started {
            started = cv.wait(started).unwrap();
        }
        drop(started);
        join
    }
}
