//! Port of `SelfTest.cs`: sets an upload limit on this process, moves data over loopback, checks
//! the rate held, removes the rule and checks the rate came back.

use crate::jsonfmt::OrderedObject;
use crate::transport::{self, HttpMethod, HttpSender, PipeSender};
use std::fmt;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const TOLERANCE: f64 = 1.3;
pub const STARVED_SHARE: f64 = 0.25;
pub const HEADROOM: f64 = 4.0;

/// An error that stops the self test partway (`SelfTestException`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfTestError(pub String);

impl fmt::Display for SelfTestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunError {
    SelfTest(String),
    Cancelled,
}

impl RunError {
    pub fn message(&self) -> String {
        match self {
            RunError::SelfTest(msg) => msg.clone(),
            RunError::Cancelled => "The operation was canceled.".to_string(),
        }
    }
}

impl From<SelfTestError> for RunError {
    fn from(err: SelfTestError) -> Self {
        RunError::SelfTest(err.0)
    }
}

static CTRL_C: AtomicBool = AtomicBool::new(false);

extern "system" fn ctrl_handler(ctrl_type: u32) -> i32 {
    // CTRL_C_EVENT = 0, CTRL_BREAK_EVENT = 1. Returning TRUE means handled: the process keeps
    // running so the test's finally block can still remove its rule.
    if ctrl_type == 0 || ctrl_type == 1 {
        CTRL_C.store(true, Ordering::SeqCst);
        1
    } else {
        0
    }
}

#[link(name = "kernel32")]
extern "system" {
    fn SetConsoleCtrlHandler(
        handler_routine: Option<extern "system" fn(u32) -> i32>,
        add: i32,
    ) -> i32;
}

/// Installs a Ctrl+C handler that asks the running self test to stop instead of killing the
/// process. Returns whether the handler was installed.
pub fn install_ctrl_c_handler() -> bool {
    CTRL_C.store(false, Ordering::SeqCst);
    unsafe { SetConsoleCtrlHandler(Some(ctrl_handler), 1) != 0 }
}

pub fn remove_ctrl_c_handler() {
    unsafe {
        SetConsoleCtrlHandler(Some(ctrl_handler), 0);
    }
}

/// Cancellation flag handed to the self test. Checks both a local flag (tests) and the process's
/// Ctrl+C handler flag.
#[derive(Clone, Default)]
pub struct CancelToken {
    local: Option<Arc<AtomicBool>>,
}

impl CancelToken {
    pub fn new() -> Self {
        Self {
            local: Some(Arc::new(AtomicBool::new(false))),
        }
    }

    pub fn cancel(&self) {
        if let Some(flag) = &self.local {
            flag.store(true, Ordering::SeqCst);
        } else {
            CTRL_C.store(true, Ordering::SeqCst);
        }
    }

    pub fn is_cancelled(&self) -> bool {
        CTRL_C.load(Ordering::SeqCst)
            || self
                .local
                .as_ref()
                .map(|f| f.load(Ordering::SeqCst))
                .unwrap_or(false)
    }

    fn check(&self) -> Result<(), RunError> {
        if self.is_cancelled() {
            Err(RunError::Cancelled)
        } else {
            Ok(())
        }
    }

    /// `Task.Delay(duration, ct)`: sleeps in small slices so cancellation is noticed promptly.
    fn sleep(&self, duration: Duration) -> Result<(), RunError> {
        let deadline = Instant::now() + duration;
        loop {
            self.check()?;
            let now = Instant::now();
            if now >= deadline {
                return Ok(());
            }
            let remaining = deadline - now;
            std::thread::sleep(remaining.min(Duration::from_millis(20)));
        }
    }
}

/// The parts of the service the self test talks to.
pub trait SelfTestService {
    /// `None` when the packet engine is running, otherwise the service's reason it isn't.
    fn get_engine_problem(&self) -> Result<Option<String>, SelfTestError>;
    fn add_upload_limit(
        &self,
        process_name: &str,
        bytes_per_second: i64,
    ) -> Result<String, SelfTestError>;
    fn remove_rule(&self, rule_id: &str) -> Result<(), SelfTestError>;
}

/// Measures how fast this process can move data to itself.
pub trait ThroughputProbe {
    fn measure_bytes_per_second(&self, ct: &CancelToken) -> Result<f64, RunError>;
}

pub struct SelfTest<'a> {
    pub service: &'a dyn SelfTestService,
    pub probe: &'a dyn ThroughputProbe,
    pub output: &'a mut dyn Write,
    pub process_name: String,
    /// Time for the service to apply or lift the rule before measuring.
    pub settle_time: Duration,
    /// Where to save what the test printed, for the diagnostics bundle, or `None` to save nothing.
    pub result_file: Option<PathBuf>,
    transcript: String,
}

impl<'a> SelfTest<'a> {
    pub fn new(
        service: &'a dyn SelfTestService,
        probe: &'a dyn ThroughputProbe,
        output: &'a mut dyn Write,
        process_name: impl Into<String>,
    ) -> Self {
        Self {
            service,
            probe,
            output,
            process_name: process_name.into(),
            settle_time: Duration::from_secs(1),
            result_file: None,
            transcript: String::new(),
        }
    }

    pub fn run(&mut self, limit_bytes_per_second: i64, ct: &CancelToken) -> Result<i32, RunError> {
        self.transcript.clear();
        let mut stopped: Option<String> = None;
        let mut cancelled = false;
        let outcome = self.test_async(limit_bytes_per_second, ct);
        match &outcome {
            Err(RunError::Cancelled) => cancelled = true,
            Err(RunError::SelfTest(message)) => stopped = Some(message.clone()),
            Ok(_) => {}
        }
        if !cancelled {
            self.save_result(stopped.as_deref());
        }
        outcome
    }

    fn save_result(&mut self, stopped: Option<&str>) {
        let Some(result_file) = self.result_file.clone() else {
            return;
        };
        let now = chrono::Utc::now();
        let mut result = format!("Run {} UTC\n", o_format(now));
        result.push_str(&self.transcript);
        if let Some(stopped) = stopped {
            result.push_str(&format!("Stopped partway: {stopped}\n"));
        }
        let write = (|| -> std::io::Result<()> {
            if let Some(parent) = result_file.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(&result_file, result.as_bytes())
        })();
        if let Err(err) = write {
            let _ = writeln!(
                self.output,
                "Couldn't save the result for onl diagnose: {}",
                io_error_message(&err)
            );
        }
    }

    /// Prints a line and keeps it for the result file.
    fn say(&mut self, line: &str) {
        let _ = writeln!(self.output, "{line}");
        self.transcript.push_str(line);
        self.transcript.push('\n');
    }

    fn test_async(&mut self, limit_bytes_per_second: i64, ct: &CancelToken) -> Result<i32, RunError> {
        let limit = limit_bytes_per_second as f64;
        let header = format!(
            "OpenNetLimit-RS self test: {} upload limit on {}",
            rate(limit),
            self.process_name
        );
        self.say(&header);

        ct.check()?;
        if let Some(problem) = self.service.get_engine_problem()? {
            return Ok(self.fail(&format!("The packet engine isn't running. {problem}")));
        }

        let unlimited = self.probe.measure_bytes_per_second(ct)?;
        self.say(&format!("  unlimited      {:>12}", rate(unlimited)));
        if unlimited < limit * HEADROOM {
            return Ok(self.fail(&format!(
                "Loopback only reached {} with no limit, too close to {} to tell. Run it again with a lower --limit.",
                rate(unlimited),
                rate(limit)
            )));
        }

        let rule_id = self.service.add_upload_limit(&self.process_name, limit_bytes_per_second)?;

        // Measure under the rule, always removing the rule afterwards even when measuring fails.
        let limited_result: Result<f64, RunError> = (|| {
            ct.sleep(self.settle_time)?;
            self.probe.measure_bytes_per_second(ct)
        })();
        let remove_result = self.service.remove_rule(&rule_id);
        // In C# the finally block's exception wins if removing also fails.
        remove_result?;
        let limited = limited_result?;

        let held = limited <= limit * TOLERANCE;
        let starved = limited < limit * STARVED_SHARE;
        self.say(&format!(
            "  limited        {:>12}  {}",
            rate(limited),
            if held && !starved { "ok" } else { "FAIL" }
        ));

        ct.sleep(self.settle_time)?;
        let lifted = self.probe.measure_bytes_per_second(ct)?;
        let restored = lifted >= limit * HEADROOM;
        self.say(&format!(
            "  rule removed   {:>12}  {}",
            rate(lifted),
            if restored { "ok" } else { "FAIL" }
        ));

        if !held {
            return Ok(self.fail(&format!(
                "The limit didn't hold. Traffic ran at {} against a {} limit.",
                rate(limited),
                rate(limit)
            )));
        }
        if starved {
            return Ok(self.fail(&format!(
                "Traffic nearly stopped under the limit ({} against {}).",
                rate(limited),
                rate(limit)
            )));
        }
        if !restored {
            return Ok(self.fail(&format!(
                "Removing the rule didn't lift the limit. Traffic stayed at {}.",
                rate(lifted)
            )));
        }

        self.say("PASS");
        Ok(0)
    }

    fn fail(&mut self, reason: &str) -> i32 {
        self.say(&format!("FAIL: {reason}"));
        1
    }
}

/// `{DateTime.UtcNow:O}`: seven fractional digits and a trailing Z.
pub fn o_format(now: chrono::DateTime<chrono::Utc>) -> String {
    // chrono's strftime doesn't take an arbitrary digit count for %.f, so build the 7-digit
    // (100 ns) fraction .NET's "O" format uses by hand.
    let fraction = now.timestamp_subsec_nanos() / 100;
    format!(
        "{}.{:07}Z",
        now.format("%Y-%m-%dT%H:%M:%S"),
        fraction
    )
}

/// The C# `SelfTest.Rate` formatting: B/s with no decimals under 1024, otherwise one decimal and
/// the largest fitting unit.
pub fn rate(bytes_per_second: f64) -> String {
    let units = ["B/s", "KB/s", "MB/s", "GB/s"];
    let mut value = bytes_per_second;
    let mut unit = 0usize;
    while value >= 1024.0 && unit < units.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} {}", value.round() as i64, units[unit])
    } else {
        let rounded = (value * 10.0).round() / 10.0;
        format!("{:.1} {}", rounded, units[unit])
    }
}

fn io_error_message(err: &std::io::Error) -> String {
    err.to_string()
}

/// Streams data from one loopback socket to another in this process and times the receiving end.
pub struct LoopbackProbe {
    pub warmup: Duration,
    pub window: Duration,
}

impl LoopbackProbe {
    pub fn new(warmup: Duration, window: Duration) -> Self {
        Self { warmup, window }
    }
}

const CHUNK_BYTES: usize = 64 * 1024;

impl ThroughputProbe for LoopbackProbe {
    fn measure_bytes_per_second(&self, ct: &CancelToken) -> Result<f64, RunError> {
        use std::io::Read;
        use std::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind(("127.0.0.1", 0))
            .map_err(|e| RunError::SelfTest(e.to_string()))?;
        let port = listener
            .local_addr()
            .map_err(|e| RunError::SelfTest(e.to_string()))?
            .port();

        let sender = TcpStream::connect(("127.0.0.1", port))
            .map_err(|e| RunError::SelfTest(e.to_string()))?;
        let (mut receiver, _) = listener
            .accept()
            .map_err(|e| RunError::SelfTest(e.to_string()))?;
        drop(listener);
        let _ = receiver.set_nodelay(true);
        let _ = sender.set_nodelay(true);

        let sending = std::thread::spawn(move || {
            let chunk = vec![0u8; CHUNK_BYTES];
            let mut stream = sender;
            loop {
                if stream.write_all(&chunk).is_err() {
                    break;
                }
            }
        });

        let end = self.warmup + self.window;
        let clock = Instant::now();
        let mut counted: u64 = 0;
        let result: Result<f64, RunError>;
        let mut buffer = vec![0u8; CHUNK_BYTES];
        loop {
            if ct.is_cancelled() {
                result = Err(RunError::Cancelled);
                break;
            }
            let elapsed = clock.elapsed();
            if elapsed >= end {
                result = Ok(counted as f64 / self.window.as_secs_f64());
                break;
            }
            let remaining = end - elapsed;
            let wait = remaining.min(Duration::from_millis(100)).max(Duration::from_millis(1));
            let _ = receiver.set_read_timeout(Some(wait));
            match receiver.read(&mut buffer) {
                Ok(0) => {
                    result = Err(RunError::SelfTest(
                        "The loopback connection closed partway through the test.".to_string(),
                    ));
                    break;
                }
                Ok(n) => {
                    if clock.elapsed() >= self.warmup {
                        counted += n as u64;
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => {
                    result = Err(RunError::SelfTest(e.to_string()));
                    break;
                }
            }
        }
        // Closing the receiver makes the sender's next write fail, ending its loop.
        drop(receiver);
        let _ = sending.join();
        result
    }
}

/// The self test's calls to the service: REST first, local pipe fallback when allowed.
pub struct RestSelfTestService<'a> {
    pub http: &'a dyn HttpSender,
    pub base_url: &'a str,
    pub api_key: Option<&'a str>,
    pub allow_pipe_fallback: bool,
    pub send_pipe: &'a PipeSender<'a>,
}

const HTTP_TIMEOUT: Duration = Duration::from_secs(100);

impl<'a> RestSelfTestService<'a> {
    fn send(
        &self,
        method: HttpMethod,
        path: &str,
        body: Option<&str>,
    ) -> Result<transport::FallbackReply, transport::HttpError> {
        transport::send_async(
            self.http,
            self.base_url,
            self.api_key,
            self.allow_pipe_fallback,
            method,
            path,
            body,
            self.send_pipe,
            HTTP_TIMEOUT,
        )
    }
}

impl<'a> SelfTestService for RestSelfTestService<'a> {
    fn get_engine_problem(&self) -> Result<Option<String>, SelfTestError> {
        let reply = match self.send(HttpMethod::Get, "/api/v1/status", None) {
            Ok(reply) => reply,
            Err(ex) => {
                return Err(SelfTestError(if self.allow_pipe_fallback {
                    format!(
                        "The OpenNetLimit-RS service isn't answering on its REST API ({}) or its local pipe. Is it running?",
                        ex.message
                    )
                } else {
                    format!(
                        "The OpenNetLimit-RS service isn't answering ({}). Is it running?",
                        ex.message
                    )
                }))
            }
        };
        if !reply.succeeded {
            return Err(SelfTestError(format!(
                "The service answered the status check with: {}",
                reply.body
            )));
        }
        let value: serde_json::Value = serde_json::from_str(&reply.body).map_err(|_| {
            SelfTestError(format!(
                "The service's answer to the status check wasn't a status: {}",
                reply.body
            ))
        })?;
        let serde_json::Value::Object(map) = value else {
            return Err(SelfTestError(format!(
                "The service's answer to the status check wasn't a status: {}",
                reply.body
            )));
        };
        if map.get("running") == Some(&serde_json::Value::Bool(true)) {
            return Ok(None);
        }
        Ok(Some(
            match map.get("engineError") {
                Some(serde_json::Value::String(s)) => s.clone(),
                _ => "The service didn't say why. Check its event log.".to_string(),
            },
        ))
    }

    fn add_upload_limit(
        &self,
        process_name: &str,
        bytes_per_second: i64,
    ) -> Result<String, SelfTestError> {
        let mut rule = OrderedObject::new();
        rule.insert("name", serde_json::Value::from("onl selftest"));
        rule.insert("processName", serde_json::Value::from(process_name));
        rule.insert("action", serde_json::Value::from("Limit"));
        rule.insert("direction", serde_json::Value::from("Upload"));
        rule.insert(
            "uploadBytesPerSecond",
            serde_json::Value::from(bytes_per_second),
        );
        let reply = self
            .send(HttpMethod::Post, "/api/v1/rules", Some(&rule.compact()))
            .map_err(|ex| SelfTestError(ex.message))?;
        if !reply.succeeded {
            return Err(SelfTestError(match &reply.hint {
                None => format!("The service turned down the test rule: {}", reply.body),
                Some(hint) => format!(
                    "The service turned down the test rule ({}). {}",
                    reply.body, hint
                ),
            }));
        }
        if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(&reply.body) {
            if let Some(serde_json::Value::String(id)) = map.get("id") {
                if let Some(guid) = normalize_guid(id) {
                    return Ok(guid);
                }
            }
        }
        Err(SelfTestError(format!(
            "The service added the test rule but didn't return its id: {}",
            reply.body
        )))
    }

    fn remove_rule(&self, rule_id: &str) -> Result<(), SelfTestError> {
        let path = format!("/api/v1/rules/{rule_id}");
        let succeeded = match self.send(HttpMethod::Delete, &path, None) {
            Ok(reply) => reply.succeeded,
            Err(_) => false,
        };
        if !succeeded {
            return Err(SelfTestError(format!(
                "Couldn't remove the test rule {rule_id}. Remove it with: onl rules remove {rule_id}"
            )));
        }
        Ok(())
    }
}

/// Parses a GUID in any of the formats `Guid.TryParse` accepts and returns its lower-case
/// hyphenated "D" form, which is what .NET serializes a `Guid` as.
pub fn normalize_guid(text: &str) -> Option<String> {
    let t = text.trim();
    let t = if t.starts_with('{') && t.ends_with('}') && t.len() >= 2 {
        &t[1..t.len() - 1]
    } else if t.starts_with('(') && t.ends_with(')') && t.len() >= 2 {
        &t[1..t.len() - 1]
    } else {
        t
    };
    let t = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    let t = t.strip_prefix("0X").or_else(|| t.strip_prefix("0x")).unwrap_or(t);
    let hex: String = t.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let lower = hex.to_ascii_lowercase();
    Some(format!(
        "{}-{}-{}-{}-{}",
        &lower[0..8],
        &lower[8..12],
        &lower[12..16],
        &lower[16..20],
        &lower[20..32]
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const LIMIT: i64 = 256 * 1024;
    const UNLIMITED: f64 = 50.0 * 1024.0 * 1024.0;

    struct FakeService {
        rule_id: String,
        engine_problem: Option<String>,
        remove_leaves_limit: bool,
        active_limit: RefCell<Option<i64>>,
        calls: RefCell<Vec<String>>,
    }

    impl FakeService {
        fn new() -> Self {
            Self {
                rule_id: "7d3c1c55-1f0e-4a43-9a32-2f3f1b0f5a10".to_string(),
                engine_problem: None,
                remove_leaves_limit: false,
                active_limit: RefCell::new(None),
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl SelfTestService for FakeService {
        fn get_engine_problem(&self) -> Result<Option<String>, SelfTestError> {
            self.calls.borrow_mut().push("status".to_string());
            Ok(self.engine_problem.clone())
        }
        fn add_upload_limit(&self, process_name: &str, bytes: i64) -> Result<String, SelfTestError> {
            self.calls
                .borrow_mut()
                .push(format!("add {process_name} {bytes}"));
            *self.active_limit.borrow_mut() = Some(bytes);
            Ok(self.rule_id.clone())
        }
        fn remove_rule(&self, rule_id: &str) -> Result<(), SelfTestError> {
            assert_eq!(rule_id, self.rule_id);
            self.calls.borrow_mut().push("remove".to_string());
            if !self.remove_leaves_limit {
                *self.active_limit.borrow_mut() = None;
            }
            Ok(())
        }
    }

    struct EngineProbe<'a> {
        service: &'a FakeService,
        limited_rate: f64,
        unlimited_rate: f64,
        throw_while_limited: bool,
    }

    impl<'a> ThroughputProbe for EngineProbe<'a> {
        fn measure_bytes_per_second(&self, _ct: &CancelToken) -> Result<f64, RunError> {
            if self.service.active_limit.borrow().is_none() {
                return Ok(self.unlimited_rate);
            }
            if self.throw_while_limited {
                return Err(RunError::SelfTest(
                    "The loopback connection closed partway through the test.".to_string(),
                ));
            }
            Ok(self.limited_rate)
        }
    }

    fn run(service: &FakeService, probe: &dyn ThroughputProbe, result_file: Option<PathBuf>) -> (Result<i32, RunError>, String) {
        let mut output: Vec<u8> = Vec::new();
        let mut test = SelfTest::new(service, probe, &mut output, "onl");
        test.settle_time = Duration::ZERO;
        test.result_file = result_file;
        let result = test.run(LIMIT, &CancelToken::new());
        (result, String::from_utf8_lossy(&output).into_owned())
    }

    #[test]
    fn limit_that_holds_passes_and_removes_the_rule() {
        let service = FakeService::new();
        let probe = EngineProbe {
            service: &service,
            limited_rate: 270.0 * 1024.0,
            unlimited_rate: UNLIMITED,
            throw_while_limited: false,
        };
        let (result, output) = run(&service, &probe, None);
        assert_eq!(result.unwrap(), 0);
        assert_eq!(
            *service.calls.borrow(),
            vec![
                "status".to_string(),
                format!("add onl {LIMIT}"),
                "remove".to_string()
            ]
        );
        assert!(service.active_limit.borrow().is_none());
        assert!(output.ends_with("PASS\n"), "{output}");
        let expected = "OpenNetLimit-RS self test: 256.0 KB/s upload limit on onl\n  unlimited         50.0 MB/s\n  limited          270.0 KB/s  ok\n  rule removed      50.0 MB/s  ok\nPASS\n";
        assert_eq!(output, expected);
    }

    #[test]
    fn limit_that_does_not_hold_fails() {
        let service = FakeService::new();
        let probe = EngineProbe {
            service: &service,
            limited_rate: 5.0 * 1024.0 * 1024.0,
            unlimited_rate: UNLIMITED,
            throw_while_limited: false,
        };
        let (result, output) = run(&service, &probe, None);
        assert_eq!(result.unwrap(), 1);
        assert!(output.contains("The limit didn't hold"));
        assert!(service.active_limit.borrow().is_none());
    }

    #[test]
    fn traffic_that_nearly_stops_under_the_limit_fails() {
        let service = FakeService::new();
        let probe = EngineProbe {
            service: &service,
            limited_rate: 10.0 * 1024.0,
            unlimited_rate: UNLIMITED,
            throw_while_limited: false,
        };
        let (result, output) = run(&service, &probe, None);
        assert_eq!(result.unwrap(), 1);
        assert!(output.contains("nearly stopped"));
    }

    #[test]
    fn limit_that_outlives_its_rule_fails() {
        let mut service = FakeService::new();
        service.remove_leaves_limit = true;
        let probe = EngineProbe {
            service: &service,
            limited_rate: 260.0 * 1024.0,
            unlimited_rate: UNLIMITED,
            throw_while_limited: false,
        };
        let (result, output) = run(&service, &probe, None);
        assert_eq!(result.unwrap(), 1);
        assert!(output.contains("didn't lift the limit"));
    }

    #[test]
    fn measurement_that_throws_still_removes_the_rule() {
        let service = FakeService::new();
        let probe = EngineProbe {
            service: &service,
            limited_rate: 0.0,
            unlimited_rate: UNLIMITED,
            throw_while_limited: true,
        };
        let (result, _) = run(&service, &probe, None);
        assert!(matches!(result, Err(RunError::SelfTest(_))));
        assert_eq!(service.calls.borrow().last().map(String::as_str), Some("remove"));
        assert!(service.active_limit.borrow().is_none());
    }

    #[test]
    fn engine_that_is_down_fails_with_the_services_reason_and_adds_no_rule() {
        let mut service = FakeService::new();
        service.engine_problem = Some("WinDivert couldn't open (error 5).".to_string());
        let probe = EngineProbe {
            service: &service,
            limited_rate: 0.0,
            unlimited_rate: UNLIMITED,
            throw_while_limited: false,
        };
        let (result, output) = run(&service, &probe, None);
        assert_eq!(result.unwrap(), 1);
        assert!(output.contains("WinDivert couldn't open (error 5)."));
        assert_eq!(*service.calls.borrow(), vec!["status".to_string()]);
    }

    #[test]
    fn loopback_too_slow_to_tell_fails_before_adding_a_rule() {
        let service = FakeService::new();
        let probe = EngineProbe {
            service: &service,
            limited_rate: 0.0,
            unlimited_rate: (LIMIT * 2) as f64,
            throw_while_limited: false,
        };
        let (result, output) = run(&service, &probe, None);
        assert_eq!(result.unwrap(), 1);
        assert!(output.contains("lower --limit"));
        assert_eq!(*service.calls.borrow(), vec!["status".to_string()]);
    }

    #[test]
    fn finished_self_test_leaves_its_result_for_the_diagnostics_bundle() {
        let dir = std::env::temp_dir().join(format!("onl-selftest-test-{}", std::process::id()));
        let result_file = dir.join("last-selftest.txt");
        let _ = std::fs::remove_dir_all(&dir);
        let service = FakeService::new();
        let probe = EngineProbe {
            service: &service,
            limited_rate: 270.0 * 1024.0,
            unlimited_rate: UNLIMITED,
            throw_while_limited: false,
        };
        let (result, _) = run(&service, &probe, Some(result_file.clone()));
        let saved = std::fs::read_to_string(&result_file).unwrap();
        assert_eq!(result.unwrap(), 0);
        assert!(saved.starts_with("Run "));
        assert!(saved.contains(" UTC\n"));
        assert!(saved.contains("limited"));
        assert!(saved.contains("PASS"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn self_test_that_stops_partway_leaves_why_for_the_diagnostics_bundle() {
        let dir = std::env::temp_dir().join(format!("onl-selftest-stop-{}", std::process::id()));
        let result_file = dir.join("last-selftest.txt");
        let _ = std::fs::remove_dir_all(&dir);
        let service = FakeService::new();
        let probe = EngineProbe {
            service: &service,
            limited_rate: 0.0,
            unlimited_rate: UNLIMITED,
            throw_while_limited: true,
        };
        let (result, _) = run(&service, &probe, Some(result_file.clone()));
        assert!(result.is_err());
        let saved = std::fs::read_to_string(&result_file).unwrap();
        assert!(saved.contains("Stopped partway: The loopback connection closed partway"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cancelled_self_test_does_not_overwrite_result_file() {
        let service = FakeService::new();
        let probe = EngineProbe {
            service: &service,
            limited_rate: 0.0,
            unlimited_rate: UNLIMITED,
            throw_while_limited: false,
        };
        let ct = CancelToken::new();
        ct.cancel();
        let mut output: Vec<u8> = Vec::new();
        let mut test = SelfTest::new(&service, &probe, &mut output, "onl");
        test.settle_time = Duration::ZERO;
        let result = test.run(LIMIT, &ct);
        assert_eq!(result, Err(RunError::Cancelled));
    }

    #[test]
    fn rate_formatting_matches_csharp() {
        assert_eq!(rate(0.0), "0 B/s");
        assert_eq!(rate(512.0), "512 B/s");
        assert_eq!(rate(1024.0), "1.0 KB/s");
        assert_eq!(rate(256.0 * 1024.0), "256.0 KB/s");
        assert_eq!(rate(270.0 * 1024.0), "270.0 KB/s");
        assert_eq!(rate(50.0 * 1024.0 * 1024.0), "50.0 MB/s");
        assert_eq!(rate(3.0 * 1024.0 * 1024.0 * 1024.0), "3.0 GB/s");
        assert_eq!(rate(1536.0 * 1024.0 * 1024.0), "1.5 GB/s");
    }

    #[test]
    fn loopback_probe_measures_the_data_it_moves() {
        let probe = LoopbackProbe::new(Duration::from_millis(200), Duration::from_millis(500));
        let measured = probe.measure_bytes_per_second(&CancelToken::new()).unwrap();
        assert!(
            measured > 1024.0 * 1024.0,
            "loopback measured {}",
            rate(measured)
        );
    }

    #[test]
    fn normalize_guid_accepts_dotnet_formats() {
        assert_eq!(
            normalize_guid("7D3C1C55-1F0E-4A43-9A32-2F3F1B0F5A10").as_deref(),
            Some("7d3c1c55-1f0e-4a43-9a32-2f3f1b0f5a10")
        );
        assert_eq!(
            normalize_guid("{7d3c1c55-1f0e-4a43-9a32-2f3f1b0f5a10}").as_deref(),
            Some("7d3c1c55-1f0e-4a43-9a32-2f3f1b0f5a10")
        );
        assert_eq!(
            normalize_guid("7d3c1c551f0e4a439a322f3f1b0f5a10").as_deref(),
            Some("7d3c1c55-1f0e-4a43-9a32-2f3f1b0f5a10")
        );
        assert_eq!(
            normalize_guid("(7d3c1c55-1f0e-4a43-9a32-2f3f1b0f5a10)").as_deref(),
            Some("7d3c1c55-1f0e-4a43-9a32-2f3f1b0f5a10")
        );
        assert_eq!(normalize_guid("not-a-guid"), None);
        assert_eq!(normalize_guid("7d3c1c55-1f0e-4a43-9a32-2f3f1b0f5a1"), None);
    }

    // ---- RestSelfTestService tests with a stub REST server and a stub pipe ----

    struct StubHttp {
        status: u16,
        body: String,
        error: Option<String>,
        requests: RefCell<Vec<(String, String, Option<String>)>>,
    }

    impl HttpSender for StubHttp {
        fn send(
            &self,
            method: HttpMethod,
            url: &str,
            _api_key: Option<&str>,
            body: Option<&str>,
            _timeout: Duration,
        ) -> Result<transport::HttpReply, transport::HttpError> {
            self.requests.borrow_mut().push((
                method.as_str().to_string(),
                url.to_string(),
                body.map(str::to_string),
            ));
            if let Some(err) = &self.error {
                return Err(transport::HttpError::new(err.clone()));
            }
            Ok(transport::HttpReply {
                status: self.status,
                body: self.body.clone(),
            })
        }
    }

    fn no_pipe(_: &str, _: Option<Duration>) -> Result<(bool, String), crate::pipe::PipeError> {
        panic!("pipe must not be used")
    }

    #[test]
    fn rule_the_self_test_posts_limits_only_this_processes_upload() {
        let rule_id = "7d3c1c55-1f0e-4a43-9a32-2f3f1b0f5a10";
        let http = StubHttp {
            status: 200,
            body: format!(r#"{{"id":"{rule_id}"}}"#),
            error: None,
            requests: RefCell::new(Vec::new()),
        };
        let service = RestSelfTestService {
            http: &http,
            base_url: "http://127.0.0.1:47719",
            api_key: None,
            allow_pipe_fallback: false,
            send_pipe: &no_pipe,
        };
        let id = service.add_upload_limit("onl", LIMIT).unwrap();
        assert_eq!(id, rule_id);
        let requests = http.requests.borrow();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].0, "POST");
        assert_eq!(requests[0].1, "http://127.0.0.1:47719/api/v1/rules");
        let sent: serde_json::Value = serde_json::from_str(requests[0].2.as_deref().unwrap()).unwrap();
        assert_eq!(sent["name"], "onl selftest");
        assert_eq!(sent["processName"], "onl");
        assert_eq!(sent["action"], "Limit");
        assert_eq!(sent["direction"], "Upload");
        assert_eq!(sent["uploadBytesPerSecond"], LIMIT);
    }

    #[test]
    fn status_check_reads_engine_problem_and_running_flag() {
        let running = StubHttp {
            status: 200,
            body: r#"{"running":true}"#.into(),
            error: None,
            requests: RefCell::new(Vec::new()),
        };
        let service = RestSelfTestService {
            http: &running,
            base_url: "http://127.0.0.1:47719",
            api_key: None,
            allow_pipe_fallback: false,
            send_pipe: &no_pipe,
        };
        assert_eq!(service.get_engine_problem().unwrap(), None);

        let stopped = StubHttp {
            status: 200,
            body: r#"{"running":false,"engineError":"WinDivert failed"}"#.into(),
            error: None,
            requests: RefCell::new(Vec::new()),
        };
        let service = RestSelfTestService {
            http: &stopped,
            base_url: "http://127.0.0.1:47719",
            api_key: None,
            allow_pipe_fallback: false,
            send_pipe: &no_pipe,
        };
        assert_eq!(
            service.get_engine_problem().unwrap().as_deref(),
            Some("WinDivert failed")
        );

        let weird = StubHttp {
            status: 200,
            body: "not json".into(),
            error: None,
            requests: RefCell::new(Vec::new()),
        };
        let service = RestSelfTestService {
            http: &weird,
            base_url: "http://127.0.0.1:47719",
            api_key: None,
            allow_pipe_fallback: false,
            send_pipe: &no_pipe,
        };
        let err = service.get_engine_problem().unwrap_err();
        assert!(err.0.contains("wasn't a status"));
    }

    #[test]
    fn service_without_the_api_key_says_which_variable_to_set() {
        let http = StubHttp {
            status: 403,
            body: r#"{"error":"api key not configured"}"#.into(),
            error: None,
            requests: RefCell::new(Vec::new()),
        };
        let service = RestSelfTestService {
            http: &http,
            base_url: "http://127.0.0.1:47719",
            api_key: None,
            allow_pipe_fallback: false,
            send_pipe: &no_pipe,
        };
        let err = service.add_upload_limit("onl", LIMIT).unwrap_err();
        assert!(err.0.contains("OPENNETLIMIT_API_KEY"), "{}", err.0);
    }

    #[test]
    fn test_rule_turned_down_for_want_of_a_key_goes_over_the_pipe() {
        let rule_id = "7d3c1c55-1f0e-4a43-9a32-2f3f1b0f5a10";
        let http = StubHttp {
            status: 403,
            body: r#"{"error":"api key not configured"}"#.into(),
            error: None,
            requests: RefCell::new(Vec::new()),
        };
        let sent: RefCell<Vec<String>> = RefCell::new(Vec::new());
        let pipe = |command: &str, _: Option<Duration>| {
            sent.borrow_mut().push(command.to_string());
            Ok((
                true,
                if command.starts_with("ADD_RULE ") {
                    format!(r#"{{"id":"{rule_id}"}}"#)
                } else {
                    r#"{"removed":true}"#.to_string()
                },
            ))
        };
        let service = RestSelfTestService {
            http: &http,
            base_url: "http://127.0.0.1:47719",
            api_key: None,
            allow_pipe_fallback: true,
            send_pipe: &pipe,
        };
        let id = service.add_upload_limit("onl", LIMIT).unwrap();
        assert_eq!(id, rule_id);
        service.remove_rule(&id).unwrap();
        let sent = sent.borrow();
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert!(sent[0].starts_with("ADD_RULE "), "{sent:?}");
        assert_eq!(sent[1], format!("REMOVE_RULE {rule_id}"));
    }

    #[test]
    fn status_check_with_the_service_down_says_so_instead_of_crashing() {
        let http = StubHttp {
            status: 200,
            body: String::new(),
            error: Some("No connection could be made".into()),
            requests: RefCell::new(Vec::new()),
        };
        let pipe = |_: &str, _: Option<Duration>| Err(crate::pipe::PipeError::ConnectTimeout);
        let service = RestSelfTestService {
            http: &http,
            base_url: "http://127.0.0.1:47719",
            api_key: None,
            allow_pipe_fallback: true,
            send_pipe: &pipe,
        };
        let err = service.get_engine_problem().unwrap_err();
        assert!(err.0.contains("Is it running?"), "{}", err.0);
        assert!(err.0.contains("local pipe"), "{}", err.0);
    }

    #[test]
    fn remove_rule_failure_says_how_to_remove_it_by_hand() {
        let http = StubHttp {
            status: 404,
            body: r#"{"error":"rule not found"}"#.into(),
            error: None,
            requests: RefCell::new(Vec::new()),
        };
        let service = RestSelfTestService {
            http: &http,
            base_url: "http://127.0.0.1:47719",
            api_key: None,
            allow_pipe_fallback: false,
            send_pipe: &no_pipe,
        };
        let err = service.remove_rule("abc").unwrap_err();
        assert_eq!(
            err.0,
            "Couldn't remove the test rule abc. Remove it with: onl rules remove abc"
        );
    }

    #[test]
    fn constants_match_csharp() {
        assert_eq!(TOLERANCE, 1.3);
        assert_eq!(STARVED_SHARE, 0.25);
        assert_eq!(HEADROOM, 4.0);
    }
}
