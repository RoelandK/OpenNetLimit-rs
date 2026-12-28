//! Service logging: Windows Event Log writer plus console output.
//!
//! The C# service registers the `OpenNetLimit` event source in the Application log and uses
//! `Microsoft.Extensions.Logging` with `AddSimpleConsole` (timestamp `yyyy-MM-dd HH:mm:ss `,
//! single line) and `AddEventLog`. `LoggerTraceListener` forwards engine trace lines into the
//! same logger. This module provides the Rust counterpart: a small logger abstraction with an
//! Event Log sink using `RegisterEventSourceW`/`ReportEventW`/`DeregisterEventSource`, and a
//! console sink. If the event source isn't registered or the process isn't elevated, the Event
//! Log call fails and the record goes to the fallback (stderr/console) without panicking.

use chrono::{DateTime, Local};
use parking_lot::Mutex;
use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::panic::AssertUnwindSafe;
use std::ptr;
use std::sync::{Arc, OnceLock};

/// Event Log source name registered by the installer, matching `AddEventLog(SourceName)`.
pub const EVENT_SOURCE_NAME: &str = "OpenNetLimit";
/// Windows log the source writes to, matching `AddEventLog(LogName)`.
pub const EVENT_LOG_NAME: &str = "Application";
/// `Microsoft.Extensions.Logging.EventLog` writes event ID 0 when no `EventId` is passed, which
/// is every log call in the upstream service.
pub const DEFAULT_EVENT_ID: u32 = 0;

pub const EVENTLOG_ERROR_TYPE: u16 = 0x0001;
pub const EVENTLOG_WARNING_TYPE: u16 = 0x0002;
pub const EVENTLOG_INFORMATION_TYPE: u16 = 0x0004;

/// Log levels mirroring `Microsoft.Extensions.Logging.LogLevel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Debug,
    Information,
    Warning,
    Error,
    Critical,
}

impl Level {
    /// `EventLogLogger.GetEntryType`: Critical/Error -> Error, Warning -> Warning, and
    /// Information/Debug/Trace -> Information.
    pub fn event_log_type(self) -> u16 {
        match self {
            Level::Error | Level::Critical => EVENTLOG_ERROR_TYPE,
            Level::Warning => EVENTLOG_WARNING_TYPE,
            Level::Information | Level::Debug => EVENTLOG_INFORMATION_TYPE,
        }
    }

    /// Level tag used by `Microsoft.Extensions.Logging.Console`'s simple console formatter.
    pub fn console_tag(self) -> &'static str {
        match self {
            Level::Debug => "dbug",
            Level::Information => "info",
            Level::Warning => "warn",
            Level::Error => "fail",
            Level::Critical => "crit",
        }
    }
}

/// One log call, before it's formatted for a sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogRecord {
    pub level: Level,
    pub event_id: u32,
    pub message: String,
}

impl LogRecord {
    pub fn new(level: Level, message: impl Into<String>) -> Self {
        Self {
            level,
            event_id: DEFAULT_EVENT_ID,
            message: message.into(),
        }
    }
}

/// What is passed to `ReportEventW`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventLogEntry {
    pub entry_type: u16,
    pub event_id: u32,
    pub message: String,
}

/// Builds the Event Log entry for a record: the level picks the event type, the event ID is 0
/// like upstream's `ILogger.Log` calls, and the message is written unchanged.
pub fn event_log_entry(level: Level, message: &str) -> EventLogEntry {
    EventLogEntry {
        entry_type: level.event_log_type(),
        event_id: DEFAULT_EVENT_ID,
        message: message.to_string(),
    }
}

/// Formats a console line like the upstream simple console: `yyyy-MM-dd HH:mm:ss` followed by
/// the level tag and message, all on one line. Event Log entries keep the raw message instead.
pub fn format_console_line(now: DateTime<Local>, level: Level, message: &str) -> String {
    let single_line = message.replace(['\r', '\n'], " ");
    format!(
        "{} {}: {}",
        now.format("%Y-%m-%d %H:%M:%S"),
        level.console_tag(),
        single_line
    )
}

/// A destination for log records.
pub trait LogSink: Send + Sync {
    fn write(&self, record: &LogRecord);
}

/// Writes the simple console format to stderr, keeping `--console` output working.
pub struct ConsoleSink;

impl ConsoleSink {
    pub fn new() -> Self {
        Self
    }
}

impl Default for ConsoleSink {
    fn default() -> Self {
        Self::new()
    }
}

impl LogSink for ConsoleSink {
    fn write(&self, record: &LogRecord) {
        let line = format_console_line(Local::now(), record.level, &record.message);
        let _ = std::panic::catch_unwind(|| {
            eprintln!("{line}");
        });
    }
}

/// Sends a record to every sink, isolating panics so one bad sink can't stop the rest.
pub struct TeeSink {
    sinks: Vec<Arc<dyn LogSink>>,
}

impl TeeSink {
    pub fn new(sinks: Vec<Arc<dyn LogSink>>) -> Self {
        Self { sinks }
    }
}

impl LogSink for TeeSink {
    fn write(&self, record: &LogRecord) {
        for sink in &self.sinks {
            let _ = std::panic::catch_unwind(AssertUnwindSafe(|| sink.write(record)));
        }
    }
}

pub type EventLogHandle = isize;

/// Test seam around the advapi32 event log calls.
pub trait EventLogApi: Send + Sync {
    fn register_event_source(&self, source: &str) -> Option<EventLogHandle>;
    fn report_event(&self, handle: EventLogHandle, entry: &EventLogEntry) -> bool;
    fn deregister_event_source(&self, handle: EventLogHandle);
}

pub struct WindowsEventLogApi;

fn wide(value: &str) -> Vec<u16> {
    OsStr::new(value)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[allow(non_snake_case)]
#[link(name = "advapi32")]
extern "system" {
    fn RegisterEventSourceW(
        lpUNCServerName: *const u16,
        lpSourceName: *const u16,
    ) -> EventLogHandle;
    fn DeregisterEventSource(hEventLog: EventLogHandle) -> i32;
    fn ReportEventW(
        hEventLog: EventLogHandle,
        wType: u16,
        wCategory: u16,
        dwEventID: u32,
        lpUserSid: *const c_void,
        wNumStrings: u16,
        dwDataSize: u32,
        lpStrings: *const *const u16,
        lpRawData: *const c_void,
    ) -> i32;
}

impl EventLogApi for WindowsEventLogApi {
    fn register_event_source(&self, source: &str) -> Option<EventLogHandle> {
        let source = wide(source);
        let handle = unsafe { RegisterEventSourceW(ptr::null(), source.as_ptr()) };
        if handle == 0 || handle == -1 {
            None
        } else {
            Some(handle)
        }
    }

    fn report_event(&self, handle: EventLogHandle, entry: &EventLogEntry) -> bool {
        let message = wide(&entry.message);
        let strings = [message.as_ptr()];
        let ok = unsafe {
            ReportEventW(
                handle,
                entry.entry_type,
                0,
                entry.event_id,
                ptr::null(),
                1,
                0,
                strings.as_ptr(),
                ptr::null(),
            )
        };
        ok != 0
    }

    fn deregister_event_source(&self, handle: EventLogHandle) {
        unsafe {
            DeregisterEventSource(handle);
        }
    }
}

/// Writes records to the Application event log through the `OpenNetLimit` source.
///
/// If the source isn't registered, the process lacks the privileges to write to the log, or a
/// write fails, the record goes to `fallback` (when one is given). Nothing here panics.
pub struct EventLogSink {
    api: Arc<dyn EventLogApi>,
    handle: Option<EventLogHandle>,
    fallback: Option<Arc<dyn LogSink>>,
}

impl EventLogSink {
    /// Opens the `OpenNetLimit` source. A missing/unregistered source leaves the sink
    /// unavailable and every record goes to `fallback`.
    pub fn windows(fallback: Option<Arc<dyn LogSink>>) -> Self {
        Self::with_api(Arc::new(WindowsEventLogApi), EVENT_SOURCE_NAME, fallback)
    }

    pub fn with_api(
        api: Arc<dyn EventLogApi>,
        source: &str,
        fallback: Option<Arc<dyn LogSink>>,
    ) -> Self {
        let handle = std::panic::catch_unwind(AssertUnwindSafe(|| api.register_event_source(source)))
            .ok()
            .flatten();
        Self {
            api,
            handle,
            fallback,
        }
    }

    pub fn is_available(&self) -> bool {
        self.handle.is_some()
    }
}

impl LogSink for EventLogSink {
    fn write(&self, record: &LogRecord) {
        let entry = event_log_entry(record.level, &record.message);
        if let Some(handle) = self.handle {
            let written = std::panic::catch_unwind(AssertUnwindSafe(|| {
                self.api.report_event(handle, &entry)
            }))
            .unwrap_or(false);
            if written {
                return;
            }
        }
        if let Some(fallback) = &self.fallback {
            let _ =
                std::panic::catch_unwind(AssertUnwindSafe(|| fallback.write(record)));
        }
    }
}

impl Drop for EventLogSink {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = std::panic::catch_unwind(AssertUnwindSafe(|| {
                self.api.deregister_event_source(handle)
            }));
        }
    }
}

/// Logger with one sink and a fallback used when the sink panics, mirroring
/// `LoggerTraceListener` swallowing a full or locked event log.
pub struct Logger {
    sink: Arc<dyn LogSink>,
    fallback: Arc<dyn LogSink>,
}

impl Logger {
    pub fn new(sink: Arc<dyn LogSink>, fallback: Arc<dyn LogSink>) -> Self {
        Self { sink, fallback }
    }

    pub fn with_console_fallback(sink: Arc<dyn LogSink>) -> Self {
        Self::new(sink, Arc::new(ConsoleSink::new()))
    }

    pub fn log_record(&self, record: &LogRecord) {
        let result = std::panic::catch_unwind(AssertUnwindSafe(|| self.sink.write(record)));
        if result.is_err() {
            let _ = std::panic::catch_unwind(AssertUnwindSafe(|| {
                self.fallback.write(record)
            }));
        }
    }

    pub fn log(&self, level: Level, message: impl Into<String>) {
        self.log_record(&LogRecord::new(level, message));
    }
}

static GLOBAL: OnceLock<Logger> = OnceLock::new();
static FALLBACK_CONSOLE: OnceLock<Logger> = OnceLock::new();

/// Installs the service logger: Event Log + console, matching the upstream host's
/// `AddSimpleConsole` + `AddEventLog`. Safe to call more than once.
pub fn init() {
    let _ = GLOBAL.get_or_init(|| {
        let console: Arc<dyn LogSink> = Arc::new(ConsoleSink::new());
        let event_log: Arc<dyn LogSink> = Arc::new(EventLogSink::windows(None));
        let sink: Arc<dyn LogSink> =
            Arc::new(TeeSink::new(vec![event_log, console.clone()]));
        Logger::new(sink, console)
    });
}

fn logger() -> &'static Logger {
    if let Some(logger) = GLOBAL.get() {
        return logger;
    }
    FALLBACK_CONSOLE.get_or_init(|| {
        let console: Arc<dyn LogSink> = Arc::new(ConsoleSink::new());
        Logger::new(console.clone(), console)
    })
}

pub fn log(level: Level, message: impl Into<String>) {
    logger().log(level, message);
}

pub fn debug(message: impl Into<String>) {
    log(Level::Debug, message);
}

pub fn info(message: impl Into<String>) {
    log(Level::Information, message);
}

pub fn warn(message: impl Into<String>) {
    log(Level::Warning, message);
}

pub fn error(message: impl Into<String>) {
    log(Level::Error, message);
}

pub fn critical(message: impl Into<String>) {
    log(Level::Critical, message);
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct RecordingSink {
        records: Mutex<Vec<LogRecord>>,
    }

    impl RecordingSink {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                records: Mutex::new(Vec::new()),
            })
        }

        fn records(&self) -> Vec<LogRecord> {
            self.records.lock().clone()
        }
    }

    impl LogSink for RecordingSink {
        fn write(&self, record: &LogRecord) {
            self.records.lock().push(record.clone());
        }
    }

    struct PanickingSink;

    impl LogSink for PanickingSink {
        fn write(&self, _record: &LogRecord) {
            panic!("The event log file is full");
        }
    }

    struct FakeEventLogApi {
        register: Option<EventLogHandle>,
        report_ok: bool,
        report_calls: Mutex<Vec<(EventLogHandle, EventLogEntry)>>,
        deregistered: Mutex<Vec<EventLogHandle>>,
        sources: Mutex<Vec<String>>,
        register_calls: AtomicUsize,
    }

    impl FakeEventLogApi {
        fn new(register: Option<EventLogHandle>, report_ok: bool) -> Arc<Self> {
            Arc::new(Self {
                register,
                report_ok,
                report_calls: Mutex::new(Vec::new()),
                deregistered: Mutex::new(Vec::new()),
                sources: Mutex::new(Vec::new()),
                register_calls: AtomicUsize::new(0),
            })
        }
    }

    impl EventLogApi for FakeEventLogApi {
        fn register_event_source(&self, source: &str) -> Option<EventLogHandle> {
            self.register_calls.fetch_add(1, Ordering::SeqCst);
            self.sources.lock().push(source.to_string());
            self.register
        }

        fn report_event(&self, handle: EventLogHandle, entry: &EventLogEntry) -> bool {
            self.report_calls.lock().push((handle, entry.clone()));
            self.report_ok
        }

        fn deregister_event_source(&self, handle: EventLogHandle) {
            self.deregistered.lock().push(handle);
        }
    }

    #[test]
    fn levels_map_to_the_same_event_log_types_as_upstream() {
        assert_eq!(Level::Critical.event_log_type(), EVENTLOG_ERROR_TYPE);
        assert_eq!(Level::Error.event_log_type(), EVENTLOG_ERROR_TYPE);
        assert_eq!(Level::Warning.event_log_type(), EVENTLOG_WARNING_TYPE);
        assert_eq!(Level::Information.event_log_type(), EVENTLOG_INFORMATION_TYPE);
        assert_eq!(Level::Debug.event_log_type(), EVENTLOG_INFORMATION_TYPE);
        assert_eq!(Level::Information.console_tag(), "info");
        assert_eq!(Level::Warning.console_tag(), "warn");
        assert_eq!(Level::Error.console_tag(), "fail");
        assert_eq!(Level::Critical.console_tag(), "crit");
        assert_eq!(Level::Debug.console_tag(), "dbug");
    }

    #[test]
    fn event_log_entries_use_event_id_zero_and_the_message_unchanged() {
        let entry = event_log_entry(Level::Error, "IPC pipe server crashed (attempt 1), restarting in 1000ms");
        assert_eq!(entry.entry_type, EVENTLOG_ERROR_TYPE);
        assert_eq!(entry.event_id, DEFAULT_EVENT_ID);
        assert_eq!(entry.event_id, 0);
        assert_eq!(entry.message, "IPC pipe server crashed (attempt 1), restarting in 1000ms");
        let critical = event_log_entry(Level::Critical, "Prerequisite validation failed");
        assert_eq!(critical.entry_type, EVENTLOG_ERROR_TYPE);
        assert_eq!(critical.event_id, 0);
    }

    #[test]
    fn console_lines_keep_the_upstream_timestamp_and_single_line_shape() {
        let now = Local.with_ymd_and_hms(2026, 12, 28, 9, 5, 7).single().unwrap();
        let line = format_console_line(now, Level::Information, "OpenNetLimit-RS service starting");
        assert_eq!(line, "2026-12-28 09:05:07 info: OpenNetLimit-RS service starting");
        let multiline = format_console_line(now, Level::Warning, "first line\nsecond line\r\nthird");
        assert_eq!(multiline, "2026-12-28 09:05:07 warn: first line second line  third");
        assert!(!multiline.contains('\n'));
    }

    #[test]
    fn event_log_writer_reports_to_the_registered_source_and_deregisters_on_drop() {
        let api = FakeEventLogApi::new(Some(42), true);
        let fallback = RecordingSink::new();
        {
            let sink = EventLogSink::with_api(api.clone(), EVENT_SOURCE_NAME, Some(fallback.clone()));
            assert!(sink.is_available());
            sink.write(&LogRecord::new(Level::Warning, "Quota warning for chrome: 90% used"));
        }
        assert_eq!(api.sources.lock().as_slice(), [EVENT_SOURCE_NAME.to_string()]);
        let calls = api.report_calls.lock().clone();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, 42);
        assert_eq!(calls[0].1.entry_type, EVENTLOG_WARNING_TYPE);
        assert_eq!(calls[0].1.event_id, 0);
        assert_eq!(calls[0].1.message, "Quota warning for chrome: 90% used");
        assert!(fallback.records().is_empty());
        assert_eq!(api.deregistered.lock().as_slice(), [42]);
    }

    #[test]
    fn unregistered_source_falls_back_to_stderr_without_panicking() {
        let api = FakeEventLogApi::new(None, true);
        let fallback = RecordingSink::new();
        let sink = EventLogSink::with_api(api.clone(), EVENT_SOURCE_NAME, Some(fallback.clone()));
        assert!(!sink.is_available());
        sink.write(&LogRecord::new(Level::Error, "OpenNetLimit-RS service stopping"));
        assert!(api.report_calls.lock().is_empty());
        let records = fallback.records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].level, Level::Error);
        assert_eq!(records[0].message, "OpenNetLimit-RS service stopping");
        assert!(api.deregistered.lock().is_empty());
    }

    #[test]
    fn failed_event_log_write_falls_back_without_panicking() {
        let api = FakeEventLogApi::new(Some(7), false);
        let fallback = RecordingSink::new();
        let sink = EventLogSink::with_api(api.clone(), EVENT_SOURCE_NAME, Some(fallback.clone()));
        sink.write(&LogRecord::new(Level::Critical, "The packet engine couldn't start"));
        assert_eq!(api.report_calls.lock().len(), 1);
        let records = fallback.records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].level, Level::Critical);
    }

    #[test]
    fn a_sink_that_panics_does_not_escape_and_the_fallback_receives_the_record() {
        let fallback = RecordingSink::new();
        let logger = Logger::new(Arc::new(PanickingSink), fallback.clone());
        logger.log(Level::Error, "NetworkLoop error (1): test");
        logger.log(Level::Information, "anything");
        let records = fallback.records();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].message, "NetworkLoop error (1): test");
        assert_eq!(records[1].level, Level::Information);
    }

    #[test]
    fn event_log_sink_windows_registration_and_drop_never_panic() {
        let fallback = RecordingSink::new();
        let sink = EventLogSink::windows(Some(fallback));
        let _ = sink.is_available();
        drop(sink);
    }
}
