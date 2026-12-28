//! Named-pipe client for `\\.\pipe\OpenNetLimit`, speaking the service's one-line protocol:
//! one UTF-8 command per line (terminated by CRLF), one JSON line back.
//!
//! Implemented directly on Win32 (`CreateFileW` / overlapped `ReadFile` / `WriteFile`) so replies
//! can time out without leaving a half-read line that would poison the next command.

/// How long a normal reply may take before the service counts as gone.
pub const DEFAULT_REPLY_TIMEOUT_MS: u32 = 5_000;
/// Pausing unloads the driver, resuming loads it, an import writes every rule and stats read the DB.
pub const SLOW_REPLY_TIMEOUT_MS: u32 = 30_000;
/// How long opening the pipe may take.
pub const CONNECT_TIMEOUT_MS: u32 = 2_000;

/// The reply timeout for a command, matching `PipeClient.ReplyTimeoutFor` in the WPF app.
pub fn reply_timeout_ms(command: &str) -> u32 {
    let verb = command.split(' ').next().unwrap_or("").trim();
    let slow = verb.eq_ignore_ascii_case("PAUSE")
        || verb.eq_ignore_ascii_case("RESUME")
        || verb.eq_ignore_ascii_case("IMPORT_RULES")
        || verb.to_ascii_uppercase().starts_with("STATS_");
    if slow {
        SLOW_REPLY_TIMEOUT_MS
    } else {
        DEFAULT_REPLY_TIMEOUT_MS
    }
}

/// A reply that is `{"error": "..."}` carries the service's refusal.
pub fn error_of(reply: Option<&str>) -> Option<String> {
    let text = reply?;
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let obj = value.as_object()?;
    let err = obj.get("error")?;
    Some(match err {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    })
}

/// Whether the reply is the service's `{"ok":true}` acknowledgement.
pub fn is_ok(reply: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(reply)
        .ok()
        .and_then(|v| v.as_object().and_then(|o| o.get("ok")).and_then(|ok| ok.as_bool()))
        == Some(true)
}

/// Whether the service answered an update with `{"error":"rule not found"}`.
pub fn is_rule_not_found(reply: Option<&str>) -> bool {
    error_of(reply).as_deref() == Some(onl_core::ipc::RULE_NOT_FOUND)
}

#[cfg(windows)]
mod imp {
    use super::reply_timeout_ms;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::time::{Duration, Instant};

    type Handle = *mut core::ffi::c_void;
    type Dword = u32;

    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
    const GENERIC_READ: Dword = 0x8000_0000;
    const GENERIC_WRITE: Dword = 0x4000_0000;
    const OPEN_EXISTING: Dword = 3;
    const FILE_FLAG_OVERLAPPED: Dword = 0x4000_0000;
    const ERROR_FILE_NOT_FOUND: Dword = 2;
    const ERROR_PIPE_BUSY: Dword = 231;
    const ERROR_IO_PENDING: Dword = 997;
    const WAIT_OBJECT_0: Dword = 0;
    const WAIT_TIMEOUT: Dword = 0x102;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: Dword,
        offset_high: Dword,
        event: Handle,
    }

    impl Overlapped {
        fn zeroed() -> Self {
            Self {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                event: std::ptr::null_mut(),
            }
        }
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            file_name: *const u16,
            desired_access: Dword,
            share_mode: Dword,
            security_attributes: *mut core::ffi::c_void,
            creation_disposition: Dword,
            flags_and_attributes: Dword,
            template_file: Handle,
        ) -> Handle;
        fn ReadFile(
            file: Handle,
            buffer: *mut u8,
            bytes_to_read: Dword,
            bytes_read: *mut Dword,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn WriteFile(
            file: Handle,
            buffer: *const u8,
            bytes_to_write: Dword,
            bytes_written: *mut Dword,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn GetOverlappedResult(
            file: Handle,
            overlapped: *mut Overlapped,
            bytes_transferred: *mut Dword,
            wait: i32,
        ) -> i32;
        fn CancelIoEx(file: Handle, overlapped: *mut Overlapped) -> i32;
        fn WaitForSingleObject(handle: Handle, milliseconds: Dword) -> Dword;
        fn CreateEventW(
            attributes: *mut core::ffi::c_void,
            manual_reset: i32,
            initial_state: i32,
            name: *const u16,
        ) -> Handle;
        fn ResetEvent(handle: Handle) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
        fn GetLastError() -> Dword;
        fn WaitNamedPipeW(name: *const u16, timeout: Dword) -> i32;
    }

    fn wide(text: &str) -> Vec<u16> {
        OsStr::new(text).encode_wide().chain(std::iter::once(0)).collect()
    }

    pub struct PipeClient {
        pipe_name: String,
        pipe_path: Vec<u16>,
        handle: Handle,
        event: Handle,
        read_buf: Vec<u8>,
        last_error: Option<String>,
    }

    // The raw handle is only used through the synchronous &mut methods of this struct.
    unsafe impl Send for PipeClient {}

    impl PipeClient {
        pub fn new() -> Self {
            Self::with_name(onl_core::ipc::PIPE_NAME)
        }

        pub fn with_name(name: &str) -> Self {
            let pipe_name = name.to_string();
            let pipe_path = wide(&format!(r"\\.\pipe\{name}"));
            Self {
                pipe_name,
                pipe_path,
                handle: std::ptr::null_mut(),
                event: std::ptr::null_mut(),
                read_buf: Vec::new(),
                last_error: None,
            }
        }

        pub fn pipe_name(&self) -> &str {
            &self.pipe_name
        }

        pub fn is_connected(&self) -> bool {
            !self.handle.is_null()
        }

        pub fn last_error(&self) -> Option<&str> {
            self.last_error.as_deref()
        }

        /// Opens the pipe, waiting up to `timeout_ms` for the service to create it.
        pub fn connect(&mut self, timeout_ms: u32) -> Result<(), String> {
            self.disconnect();
            self.last_error = None;
            let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
            loop {
                let handle = unsafe {
                    CreateFileW(
                        self.pipe_path.as_ptr(),
                        GENERIC_READ | GENERIC_WRITE,
                        0,
                        std::ptr::null_mut(),
                        OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED,
                        std::ptr::null_mut(),
                    )
                };
                if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
                    let event = unsafe { CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null()) };
                    if event.is_null() {
                        unsafe { CloseHandle(handle) };
                        let message = "Couldn't create the pipe event.".to_string();
                        self.last_error = Some(message.clone());
                        return Err(message);
                    }
                    self.handle = handle;
                    self.event = event;
                    self.read_buf.clear();
                    return Ok(());
                }

                let err = unsafe { GetLastError() };
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    let message = describe_connect_error(err);
                    self.last_error = Some(message.clone());
                    return Err(message);
                }
                match err {
                    ERROR_PIPE_BUSY => {
                        let wait_ms = remaining.as_millis().min(u32::MAX as u128) as u32;
                        unsafe { WaitNamedPipeW(self.pipe_path.as_ptr(), wait_ms) };
                    }
                    ERROR_FILE_NOT_FOUND => {
                        std::thread::sleep(remaining.min(Duration::from_millis(100)));
                    }
                    _ => {
                        // Access denied or a broken pipe: retrying won't help, but wait out a short
                        // back-off so a transient state during service start isn't fatal.
                        std::thread::sleep(remaining.min(Duration::from_millis(150)));
                    }
                }
            }
        }

        pub fn disconnect(&mut self) {
            unsafe {
                if !self.handle.is_null() {
                    CancelIoEx(self.handle, std::ptr::null_mut());
                    CloseHandle(self.handle);
                }
                if !self.event.is_null() {
                    CloseHandle(self.event);
                }
            }
            self.handle = std::ptr::null_mut();
            self.event = std::ptr::null_mut();
            self.read_buf.clear();
        }

        /// Sends one command and waits for its one-line reply. `None` when the pipe failed or the
        /// reply timed out; the client disconnects in that case so the caller reconnects.
        pub fn send_command(&mut self, command: &str) -> Option<String> {
            self.send_command_timeout(command, reply_timeout_ms(command))
        }

        pub fn send_command_timeout(&mut self, command: &str, timeout_ms: u32) -> Option<String> {
            if !self.is_connected() {
                self.last_error = Some("Service not running".into());
                return None;
            }
            let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
            // The service reads one command per line; never let a value smuggle in another line.
            let clean: String = command.chars().map(|c| if c == '\r' || c == '\n' { ' ' } else { c }).collect();
            let mut payload = clean.into_bytes();
            payload.extend_from_slice(b"\r\n");
            if let Err(message) = self.write_all(&payload, deadline) {
                self.fail(&message);
                return None;
            }
            match self.read_line(deadline) {
                Ok(line) => Some(line),
                Err(message) => {
                    self.fail(&message);
                    None
                }
            }
        }

        fn fail(&mut self, message: &str) {
            self.last_error = Some(message.to_string());
            self.disconnect();
        }

        fn remaining_ms(deadline: Instant) -> Option<u32> {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                None
            } else {
                Some(remaining.as_millis().min(u32::MAX as u128) as u32)
            }
        }

        fn write_all(&mut self, mut data: &[u8], deadline: Instant) -> Result<(), String> {
            while !data.is_empty() {
                let Some(wait_ms) = Self::remaining_ms(deadline) else {
                    return Err("The service didn't answer in time.".into());
                };
                unsafe {
                    ResetEvent(self.event);
                }
                let mut ov = Overlapped::zeroed();
                ov.event = self.event;
                let mut written: Dword = 0;
                let len = data.len().min(u32::MAX as usize) as Dword;
                let ok = unsafe { WriteFile(self.handle, data.as_ptr(), len, &mut written, &mut ov) };
                if ok == 0 {
                    let err = unsafe { GetLastError() };
                    if err != ERROR_IO_PENDING {
                        return Err(describe_io_error(err, "write"));
                    }
                    match self.wait_overlapped(&mut ov, &mut written, wait_ms) {
                        Ok(()) => {}
                        Err(message) => return Err(message),
                    }
                }
                if written == 0 {
                    return Err("The service closed the pipe.".into());
                }
                data = &data[written as usize..];
            }
            Ok(())
        }

        fn wait_overlapped(
            &mut self,
            ov: &mut Overlapped,
            transferred: &mut Dword,
            wait_ms: u32,
        ) -> Result<(), String> {
            let wait = unsafe { WaitForSingleObject(self.event, wait_ms) };
            if wait == WAIT_OBJECT_0 {
                let ok = unsafe { GetOverlappedResult(self.handle, ov, transferred, 0) };
                if ok == 0 {
                    let err = unsafe { GetLastError() };
                    return Err(describe_io_error(err, "read"));
                }
                return Ok(());
            }
            // Timed out (or the wait failed): cancel this operation so the handle isn't left with
            // a pending I/O that would corrupt the next command.
            unsafe { CancelIoEx(self.handle, ov) };
            if wait == WAIT_TIMEOUT {
                Err("The service didn't answer in time.".into())
            } else {
                Err("Waiting for the service failed.".into())
            }
        }

        fn read_line(&mut self, deadline: Instant) -> Result<String, String> {
            loop {
                if let Some(pos) = self.read_buf.iter().position(|b| *b == b'\n') {
                    let mut line: Vec<u8> = self.read_buf.drain(..=pos).collect();
                    if line.last() == Some(&b'\n') {
                        line.pop();
                    }
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    return Ok(String::from_utf8_lossy(&line).trim_start_matches('\u{feff}').to_string());
                }
                let Some(wait_ms) = Self::remaining_ms(deadline) else {
                    return Err("The service didn't answer in time.".into());
                };
                unsafe {
                    ResetEvent(self.event);
                }
                let mut tmp = [0u8; 4096];
                let mut ov = Overlapped::zeroed();
                ov.event = self.event;
                let mut read: Dword = 0;
                let ok = unsafe { ReadFile(self.handle, tmp.as_mut_ptr(), tmp.len() as Dword, &mut read, &mut ov) };
                if ok == 0 {
                    let err = unsafe { GetLastError() };
                    if err != ERROR_IO_PENDING {
                        return Err(describe_io_error(err, "read"));
                    }
                    self.wait_overlapped(&mut ov, &mut read, wait_ms)?;
                }
                if read == 0 {
                    return Err("The service closed the pipe without replying.".into());
                }
                self.read_buf.extend_from_slice(&tmp[..read as usize]);
                if self.read_buf.len() > 64 * 1024 * 1024 {
                    return Err("The service's reply was too large.".into());
                }
            }
        }
    }

    impl Default for PipeClient {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Drop for PipeClient {
        fn drop(&mut self) {
            self.disconnect();
        }
    }

    fn describe_connect_error(code: Dword) -> String {
        match code {
            ERROR_FILE_NOT_FOUND | ERROR_PIPE_BUSY => "Service not running".to_string(),
            5 => "Access is denied while opening the OpenNetLimit-RS service pipe.".to_string(),
            other => format!("Couldn't open the OpenNetLimit-RS service pipe (error {other})."),
        }
    }

    fn describe_io_error(code: Dword, what: &str) -> String {
        match code {
            109 | 232 | 233 => "The service closed the pipe.".to_string(), // broken pipe / no process / pipe closing
            995 => "The pipe operation was cancelled.".to_string(),
            other => format!("The pipe {what} failed (error {other})."),
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub struct PipeClient {
        pipe_name: String,
        last_error: Option<String>,
    }

    impl PipeClient {
        pub fn new() -> Self {
            Self::with_name(onl_core::ipc::PIPE_NAME)
        }
        pub fn with_name(name: &str) -> Self {
            Self {
                pipe_name: name.to_string(),
                last_error: None,
            }
        }
        pub fn pipe_name(&self) -> &str {
            &self.pipe_name
        }
        pub fn is_connected(&self) -> bool {
            false
        }
        pub fn last_error(&self) -> Option<&str> {
            self.last_error.as_deref()
        }
        pub fn connect(&mut self, _timeout_ms: u32) -> Result<(), String> {
            self.last_error = Some("Service not running".into());
            Err("Service not running".into())
        }
        pub fn disconnect(&mut self) {}
        pub fn send_command(&mut self, _command: &str) -> Option<String> {
            self.last_error = Some("Service not running".into());
            None
        }
        pub fn send_command_timeout(&mut self, _command: &str, _timeout_ms: u32) -> Option<String> {
            self.last_error = Some("Service not running".into());
            None
        }
    }

    impl Default for PipeClient {
        fn default() -> Self {
            Self::new()
        }
    }
}

pub use imp::PipeClient;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slow_commands_get_the_long_timeout() {
        assert_eq!(reply_timeout_ms("PAUSE {\"stayPaused\":false}"), SLOW_REPLY_TIMEOUT_MS);
        assert_eq!(reply_timeout_ms("RESUME"), SLOW_REPLY_TIMEOUT_MS);
        assert_eq!(reply_timeout_ms("IMPORT_RULES []"), SLOW_REPLY_TIMEOUT_MS);
        assert_eq!(reply_timeout_ms("STATS_HOURLY steam"), SLOW_REPLY_TIMEOUT_MS);
        assert_eq!(reply_timeout_ms("STATS_DAILY"), SLOW_REPLY_TIMEOUT_MS);
        assert_eq!(reply_timeout_ms("SNAPSHOT"), DEFAULT_REPLY_TIMEOUT_MS);
        assert_eq!(reply_timeout_ms("ADD_RULE {}"), DEFAULT_REPLY_TIMEOUT_MS);
    }

    #[test]
    fn parses_service_replies() {
        assert_eq!(error_of(Some(r#"{"error":"rule not found"}"#)).as_deref(), Some("rule not found"));
        assert_eq!(error_of(Some(r#"{"error":42}"#)).as_deref(), Some("42"));
        assert_eq!(error_of(Some(r#"{"ok":true}"#)), None);
        assert_eq!(error_of(None), None);
        assert_eq!(error_of(Some("not json")), None);
        assert!(is_ok(r#"{"ok":true}"#));
        assert!(!is_ok(r#"{"ok":false}"#));
        assert!(!is_ok("[]"));
        assert!(is_rule_not_found(Some(r#"{"error":"rule not found"}"#)));
        assert!(!is_rule_not_found(Some(r#"{"error":"other"}"#)));
    }

    #[test]
    fn connecting_to_a_missing_pipe_fails_quickly_with_the_service_not_running() {
        let mut client = PipeClient::with_name(&format!("onl-ui-test-missing-{}", uuid::Uuid::new_v4()));
        let started = std::time::Instant::now();
        let result = client.connect(150);
        assert!(result.is_err());
        assert_eq!(client.last_error(), Some("Service not running"));
        assert!(client.send_command("STATUS").is_none());
        assert!(started.elapsed() < std::time::Duration::from_secs(3));
    }
}
