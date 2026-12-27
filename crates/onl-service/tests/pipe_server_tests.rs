use onl_service::api::{ApiKeySettings, MemoryKeyStore, RestApiOptions, RestApiRouter};
use onl_service::backend::{InMemoryBackend, ServiceBackend};
use onl_service::ipc::{PipeServer, PipeServerHandle};
use onl_core::models::{AskPrompt, AskStatus};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

type Handle = isize;
const INVALID_HANDLE_VALUE: Handle = -1;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 3;
const ERROR_PIPE_BUSY: u32 = 231;

#[allow(non_snake_case)]
#[link(name = "kernel32")]
extern "system" {
    fn CreateFileW(
        lpFileName: *const u16,
        dwDesiredAccess: u32,
        dwShareMode: u32,
        lpSecurityAttributes: *const std::ffi::c_void,
        dwCreationDisposition: u32,
        dwFlagsAndAttributes: u32,
        hTemplateFile: Handle,
    ) -> Handle;
    fn ReadFile(
        hFile: Handle,
        lpBuffer: *mut u8,
        nNumberOfBytesToRead: u32,
        lpNumberOfBytesRead: *mut u32,
        lpOverlapped: *mut std::ffi::c_void,
    ) -> i32;
    fn WriteFile(
        hFile: Handle,
        lpBuffer: *const u8,
        nNumberOfBytesToWrite: u32,
        lpNumberOfBytesWritten: *mut u32,
        lpOverlapped: *mut std::ffi::c_void,
    ) -> i32;
    fn CloseHandle(hObject: Handle) -> i32;
    fn GetLastError() -> u32;
    fn WaitNamedPipeW(lpNamedPipeName: *const u16, nTimeOut: u32) -> i32;
}

fn to_wide(value: &str) -> Vec<u16> {
    OsStr::new(value).encode_wide().chain(std::iter::once(0)).collect()
}

struct TestClient {
    handle: Handle,
}

impl TestClient {
    fn connect(pipe_name: &str) -> Result<Self, u32> {
        let full = format!(r"\\.\pipe\{pipe_name}");
        let wide = to_wide(&full);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    ptr::null(),
                    OPEN_EXISTING,
                    0,
                    0,
                )
            };
            if handle != INVALID_HANDLE_VALUE && handle != 0 {
                return Ok(Self { handle });
            }
            let error = unsafe { GetLastError() };
            if Instant::now() > deadline {
                return Err(error);
            }
            if error == ERROR_PIPE_BUSY {
                unsafe {
                    WaitNamedPipeW(wide.as_ptr(), 100);
                }
            } else {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    fn write_all(&self, bytes: &[u8]) -> Result<(), u32> {
        let mut offset = 0usize;
        while offset < bytes.len() {
            let mut written = 0u32;
            let ok = unsafe {
                WriteFile(
                    self.handle,
                    bytes[offset..].as_ptr(),
                    (bytes.len() - offset) as u32,
                    &mut written,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(unsafe { GetLastError() });
            }
            if written == 0 {
                return Err(1);
            }
            offset += written as usize;
        }
        Ok(())
    }

    fn send_raw(&self, text: &str) -> Result<(), u32> {
        self.write_all(text.as_bytes())
    }

    fn send(&self, line: &str) -> Result<(), u32> {
        self.write_all(format!("{line}\r\n").as_bytes())
    }

    fn read_line(&self) -> Option<String> {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let mut read = 0u32;
            let ok = unsafe {
                ReadFile(
                    self.handle,
                    byte.as_mut_ptr(),
                    1,
                    &mut read,
                    ptr::null_mut(),
                )
            };
            if ok == 0 || read == 0 {
                return if line.is_empty() {
                    None
                } else {
                    Some(String::from_utf8_lossy(&line).into_owned())
                };
            }
            if byte[0] == b'\n' {
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Some(String::from_utf8_lossy(&line).into_owned());
            }
            line.push(byte[0]);
        }
    }

    fn call(&self, line: &str) -> String {
        self.send(line).unwrap();
        self.read_line().expect("server reply")
    }
}

impl Drop for TestClient {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

struct Running {
    _server: Arc<PipeServer>,
    handle: Option<PipeServerHandle>,
    name: String,
}

impl Running {
    fn start(server: Arc<PipeServer>) -> Self {
        let name = server.pipe_name().to_string();
        let handle = server.start().expect("pipe server starts");
        Self {
            _server: server,
            handle: Some(handle),
            name,
        }
    }
    fn client(&self) -> TestClient {
        TestClient::connect(&self.name).expect("connect")
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.stop();
        }
    }
}

fn unique_name() -> String {
    format!("OpenNetLimit-test-{}", Uuid::new_v4().simple())
}

fn base_server(backend: Arc<dyn ServiceBackend>, admin: bool) -> PipeServer {
    PipeServer::new(backend)
        .with_pipe_name(unique_name())
        .with_identify_client(Arc::new(move |_| ("PC\\tester".to_string(), admin)))
        .with_client_is_elevated(Arc::new(move |_| admin))
}

fn server_for(backend: Arc<dyn ServiceBackend>, admin: bool) -> Arc<PipeServer> {
    Arc::new(base_server(backend, admin))
}

fn error_of(reply: &str) -> String {
    let value: serde_json::Value = serde_json::from_str(reply).unwrap();
    value["error"].as_str().unwrap_or("").to_string()
}

#[test]
fn pipe_name_and_bounded_requests() {
    let backend = Arc::new(InMemoryBackend::new());
    let server = PipeServer::new(backend);
    assert_eq!(server.pipe_name(), "OpenNetLimit");

    let running = Running::start(server_for(Arc::new(InMemoryBackend::new()), false));
    let client = running.client();
    // One connection, multiple LF and CRLF lines, including a pipelined pair.
    client.send_raw("STATUS\r\nRULES\n").unwrap();
    let status = client.read_line().unwrap();
    let rules = client.read_line().unwrap();
    assert!(status.contains("\"running\":true"), "{status}");
    assert!(status.starts_with('{') && status.ends_with('}'));
    assert_eq!(rules, "[]");

    // Lowercase command, leading/trailing whitespace behavior, errors keep the connection open.
    let reply = client.call("status");
    assert!(reply.contains("\"running\":true"));
    let reply = client.call("UNKNOWN_COMMAND");
    assert_eq!(error_of(&reply), "unknown command");
    let reply = client.call("   ");
    assert_eq!(error_of(&reply), "invalid request");
    let reply = client.call("STATUS");
    assert!(reply.contains("\"running\":true"));
}

#[test]
fn non_admin_can_read_but_every_write_command_is_refused() {
    let backend = Arc::new(InMemoryBackend::new());
    let running = Running::start(server_for(backend.clone(), false));
    let client = running.client();
    let rule = r#"{"processName":"chrome"}"#;
    for (command, payload) in [
        ("ADD_RULE", rule),
        ("REMOVE_RULE", "11111111-1111-4111-8111-111111111111"),
        ("UPDATE_RULE", r#"{"id":"11111111-1111-4111-8111-111111111111","processName":"chrome"}"#),
        ("IMPORT_RULES", "[{\"processName\":\"chrome\"}]"),
        ("VERIFY_PROCESS", r"C:\Windows\notepad.exe"),
        ("GEOIP", "8.8.8.8"),
        ("ADD_ALERT_RULE", r#"{"processName":"chrome","thresholdBytesPerSecond":1024}"#),
        ("UPDATE_ALERT_RULE", r#"{"id":"11111111-1111-4111-8111-111111111111","processName":"chrome"}"#),
        ("REMOVE_ALERT_RULE", "11111111-1111-4111-8111-111111111111"),
        ("RELOAD_PLUGINS", ""),
        ("PAUSE", ""),
        ("RESUME", ""),
        ("SET_PC_LIMIT", r#"{"downloadBytesPerSecond":1024}"#),
        ("CHANGE_PC_LIMIT", r#"{"downloadBytesPerSecond":1024}"#),
        ("SET_ASK_MODE", r#"{"enabled":true}"#),
        ("ASK_ANSWER", r#"{"id":"11111111-1111-4111-8111-111111111111","choice":"Block"}"#),
        ("SET_API_KEY", r#"{"key":"new-key-0123456789abcdef"}"#),
        ("CLEAR_API_KEY", ""),
    ] {
        let line = if payload.is_empty() {
            command.to_string()
        } else {
            format!("{command} {payload}")
        };
        let reply = client.call(&line);
        assert_eq!(error_of(&reply), "unauthorized: admin required", "{command}: {reply}");
    }
    let reply = client.call("RULES");
    assert_eq!(reply, "[]");
    assert!(backend.rules().is_empty());
    assert_eq!(backend.pc_limit(), onl_core::models::WholePcLimit::OFF);
}

#[test]
fn admin_command_round_trips() {
    let backend = Arc::new(InMemoryBackend::new());
    let running = Running::start(server_for(backend.clone(), true));
    let client = running.client();

    let reply = client.call(r#"ADD_RULE {"processName":"steam.exe","downloadBytesPerSecond":2048}"#);
    let added: serde_json::Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(added["ok"], true, "{reply}");
    let id = added["id"].as_str().unwrap().to_string();

    let rules: serde_json::Value = serde_json::from_str(&client.call("RULES")).unwrap();
    assert_eq!(rules.as_array().unwrap().len(), 1);
    assert_eq!(rules[0]["processName"], "steam");
    assert_eq!(rules[0]["downloadBytesPerSecond"], 2048);

    let export = client.call("EXPORT_RULES");
    assert!(!export.contains('\n'), "export fits one line: {export}");
    let export_value: serde_json::Value = serde_json::from_str(&export).unwrap();
    assert_eq!(export_value.as_array().unwrap().len(), 1);

    let update = format!(
        r#"UPDATE_RULE {{"id":"{id}","processName":"steam","uploadBytesPerSecond":77}}"#
    );
    let reply = client.call(&update);
    assert!(reply.contains("\"ok\":true"), "{reply}");
    assert_eq!(backend.rule(Uuid::parse_str(&id).unwrap()).unwrap().upload_bytes_per_second, 77);

    let reply = client.call(r#"UPDATE_RULE {"id":"22222222-2222-4222-8222-222222222222","processName":"x"}"#);
    assert_eq!(error_of(&reply), "rule not found");
    let reply = client.call(r#"ADD_RULE {"downloadBytesPerSecond":1}"#);
    assert!(error_of(&reply).contains("ProcessName or ProcessPath"), "{reply}");
    let reply = client.call("ADD_RULE null");
    assert_eq!(error_of(&reply), "invalid rule");
    let reply = client.call("ADD_RULE {bad");
    assert!(error_of(&reply).starts_with("invalid JSON: "), "{reply}");
    let reply = client.call(r#"ADD_RULE {"processName":"x","action":"Throttle"}"#);
    assert!(error_of(&reply).contains("Limit, Block, Allow"), "{reply}");
    let reply = client.call("REMOVE_RULE not-a-guid");
    assert_eq!(error_of(&reply), "invalid guid");
    let reply = client.call(&format!("UPDATE_RULE {{\"id\":\"{id}\",\"processPath\":\"\"}}"));
    assert!(error_of(&reply).contains("ProcessName or ProcessPath"));

    // Group rules: group name required, trims, groups list.
    let reply = client.call("GROUP_RULES");
    assert_eq!(error_of(&reply), "group name is required");
    let reply = client.call("GROUPS");
    assert_eq!(reply, "[]");

    // Remove the rule, then removing again still answers ok.
    assert!(client.call(&format!("REMOVE_RULE {id}")).contains("\"ok\":true"));
    assert!(backend.rules().is_empty());
    assert!(client.call(&format!("REMOVE_RULE {id}")).contains("\"ok\":true"));

    // Alert rules.
    let reply = client.call(r#"ADD_ALERT_RULE {"name":"Big","processName":"steam","thresholdBytesPerSecond":1024}"#);
    assert!(reply.contains("\"ok\":true"), "{reply}");
    let alerts: serde_json::Value = serde_json::from_str(&client.call("ALERT_RULES")).unwrap();
    assert_eq!(alerts.as_array().unwrap().len(), 1);
    let alert_id = alerts[0]["id"].as_str().unwrap().to_string();
    let reply = client.call(&format!(r#"UPDATE_ALERT_RULE {{"id":"{alert_id}","name":"Bigger"}}"#));
    assert!(reply.contains("\"ok\":true"));
    assert_eq!(backend.alert_rule(Uuid::parse_str(&alert_id).unwrap()).unwrap().name, "Bigger");
    let reply = client.call("ALERT_EVENTS");
    assert_eq!(reply, "[]");
    assert!(client.call(&format!("REMOVE_ALERT_RULE {alert_id}")).contains("\"ok\":true"));
    let reply = client.call("REMOVE_ALERT_RULE bad");
    assert_eq!(error_of(&reply), "invalid guid");

    // PC limit.
    let reply = client.call(r#"SET_PC_LIMIT {"DownloadBytesPerSecond":1024,"IncludeLan":true}"#);
    assert_eq!(reply, client.call("PC_LIMIT"));
    let value: serde_json::Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(value["downloadBytesPerSecond"], 1024);
    assert_eq!(value["includeLan"], true);
    let reply = client.call(r#"CHANGE_PC_LIMIT {"uploadBytesPerSecond":512}"#);
    let value: serde_json::Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(value["downloadBytesPerSecond"], 1024);
    assert_eq!(value["uploadBytesPerSecond"], 512);
    assert!(value["includeLan"].as_bool().unwrap());
    for (payload, why) in [
        (r#"{"uploadBytesPerSecond":-1}"#, "negative"),
        ("{}", "give downloadBytesPerSecond"),
        ("not json", "invalid JSON"),
    ] {
        let reply = client.call(&format!("SET_PC_LIMIT {payload}"));
        assert!(error_of(&reply).contains(why), "{payload}: {reply}");
    }
    for (payload, why) in [
        ("{}", "give downloadBytesPerSecond, uploadBytesPerSecond, includeLan or followLine"),
        (r#"{"includeLan":null}"#, "be null. Leave it out"),
        (r#"{"upload":1}"#, "upload"),
        (r#"{"includeLan":true,"IncludeLan":false}"#, "more than once"),
    ] {
        let reply = client.call(&format!("CHANGE_PC_LIMIT {payload}"));
        assert!(error_of(&reply).contains(why), "{payload}: {reply}");
    }

    // Pause / resume with stay flag and invalid JSON.
    let reply = client.call(r#"PAUSE {"stayPaused":true}"#);
    let value: serde_json::Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(value["paused"], true);
    assert_eq!(value["stayPaused"], true);
    let reply = client.call("RESUME");
    let value: serde_json::Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(value["running"], true);
    assert_eq!(value["paused"], false);
    let reply = client.call("PAUSE {bad");
    assert!(error_of(&reply).starts_with("invalid JSON: "));
    let reply = client.call(r#"PAUSE {"stayPaused":"yes"}"#);
    assert!(error_of(&reply).starts_with("invalid JSON: "));

    // Stats unavailable in the in-memory backend (unless wired).
    for command in ["STATS_HOURLY", "STATS_DAILY", "STATS_TOP"] {
        assert_eq!(error_of(&client.call(command)), "stats unavailable");
    }
    assert_eq!(client.call("QUOTAS"), "[]");
    assert_eq!(client.call("CONNECTION_LOG"), "[]");
    assert_eq!(
        client.call("ASK"),
        r#"{"enabled":false,"askWhenMetered":false,"onForMetered":false,"pending":[]}"#
    );
    assert_eq!(client.call("CONNECTIONS"), "[]");
    assert_eq!(client.call("CONNECTIONS chrome"), r#"{"error":"give a process ID, or nothing for every process"}"#);
    assert_eq!(client.call("PLUGINS"), "[]");
    assert_eq!(client.call("RELOAD_PLUGINS"), "[]");

    // Ask mode with a waiting prompt.
    let mut prompt = AskPrompt::default();
    prompt.process_name = "game".into();
    prompt.remote_port = 443;
    let prompt_id = prompt.id;
    backend.set_ask_status(AskStatus {
        enabled: false,
        pending: vec![prompt],
        ..Default::default()
    });
    let reply = client.call(r#"SET_ASK_MODE {"Enabled":true}"#);
    let value: serde_json::Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(value["enabled"], true);
    let reply = client.call(r#"SET_ASK_MODE {}"#);
    assert!(error_of(&reply).contains("say whether Ask mode is on"));
    let reply = client.call(&format!(r#"ASK_ANSWER {{"ID":"{prompt_id}","Choice":"Block"}}"#));
    let value: serde_json::Value = serde_json::from_str(&reply).unwrap();
    assert!(value["pending"].as_array().unwrap().is_empty());
    let reply = client.call(r#"ASK_ANSWER {"choice":"Block"}"#);
    assert!(error_of(&reply).contains("say which prompt this answers"));
    let reply = client.call(&format!(r#"ASK_ANSWER {{"id":"{prompt_id}","choice":"Block"}}"#));
    assert!(error_of(&reply).contains("waiting for an answer"));
    assert_eq!(backend.ask_status().pending.len(), 0);

    // Connections with a process ID filter.
    backend.set_open_connections(vec![
        onl_core::models::OpenConnection {
            process_id: 7,
            remote_port: 443,
            ..Default::default()
        },
        onl_core::models::OpenConnection {
            process_id: 8,
            remote_port: 80,
            ..Default::default()
        },
    ]);
    let json: serde_json::Value = serde_json::from_str(&client.call("CONNECTIONS 7")).unwrap();
    assert_eq!(json.as_array().unwrap().len(), 1);
    assert_eq!(json[0]["remotePort"], 443);
    let json: serde_json::Value = serde_json::from_str(&client.call("CONNECTIONS")).unwrap();
    assert_eq!(json.as_array().unwrap().len(), 2);

    // Verify/geoip defaults from InMemoryBackend.
    let reply = client.call("VERIFY_PROCESS");
    assert_eq!(error_of(&reply), "process path is required");
    let reply = client.call(r#"VERIFY_PROCESS C:\Tools\app.exe"#);
    assert!(reply.contains("\"status\":0"), "{reply}");
    let reply = client.call("GEOIP not-an-ip");
    assert_eq!(error_of(&reply), "valid IP address is required");
    let reply = client.call("GEOIP 8.8.8.8");
    assert!(reply.contains("\"status\":0"), "{reply}");
}

#[test]
fn changes_refused_blocks_rule_changes_but_not_reads_or_ask_allow_once() {
    let backend = Arc::new(InMemoryBackend::new());
    backend.set_changes_refused(Some("rules.json didn't load"));
    let running = Running::start(server_for(backend.clone(), true));
    let client = running.client();

    let reply = client.call(r#"ADD_RULE {"processName":"steam"}"#);
    assert_eq!(error_of(&reply), "rules.json didn't load");
    let reply = client.call(r#"SET_PC_LIMIT {"downloadBytesPerSecond":1024}"#);
    assert_eq!(error_of(&reply), "rules.json didn't load");
    let reply = client.call(r#"ADD_ALERT_RULE {"processName":"steam"}"#);
    assert_eq!(error_of(&reply), "rules.json didn't load");
    let reply = client.call("RULES");
    assert_eq!(reply, "[]");
    assert_eq!(client.call("PC_LIMIT").contains("downloadBytesPerSecond"), true);

    // Direct backend process invocation applies the same refusal check.
    let direct = PipeServer::new(backend.clone()).process_command("ADD_RULE", r#"{"processName":"x"}"#);
    assert_eq!(error_of(&direct), "rules.json didn't load");
}

#[test]
fn engine_unavailable_answers_are_the_original_messages() {
    let backend = Arc::new(InMemoryBackend::new().with_engine_control(false));
    let running = Running::start(server_for(backend, true));
    let client = running.client();
    assert_eq!(error_of(&client.call("PAUSE")), "engine control unavailable");
    assert_eq!(error_of(&client.call("RESUME")), "engine control unavailable");
    assert_eq!(error_of(&client.call(r#"SET_PC_LIMIT {"downloadBytesPerSecond":1}"#)), "engine control unavailable");
    assert_eq!(error_of(&client.call(r#"CHANGE_PC_LIMIT {"downloadBytesPerSecond":1}"#)), "engine control unavailable");
    assert_eq!(error_of(&client.call(r#"SET_ASK_MODE {"enabled":true}"#)), "engine control unavailable");
    assert_eq!(error_of(&client.call("SET_API_KEY {}")), "API key settings unavailable");
    assert_eq!(error_of(&client.call("CLEAR_API_KEY")), "API key settings unavailable");
}

#[test]
fn set_and_clear_api_key_over_pipe_take_effect_on_rest_router() {
    let store = Arc::new(MemoryKeyStore::new());
    let options = RestApiOptions::create(None, None, false, false);
    let settings = Arc::new(ApiKeySettings::with_store(options.clone(), store.clone()));
    let backend = Arc::new(InMemoryBackend::new().with_api_key_settings(settings));
    let router = RestApiRouter::new(backend.clone(), options.clone());
    let running = Running::start(server_for(backend, true));
    let client = running.client();
    let new_key = "new-key-0123456789abcdef";

    let reply = client.call(&format!(r#"SET_API_KEY {{"key":"{new_key}"}}"#));
    let value: serde_json::Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(value["ok"], true);
    assert!(value["message"].as_str().unwrap().contains("from now on"));
    assert!(!reply.contains(new_key));
    assert_eq!(store.saved().as_deref(), Some(new_key));
    assert!(router
        .authorize(&onl_service::api::RestApiRequest::new(
            "POST",
            "/api/v1/rules",
            "",
            "{}",
            true,
            Some(new_key.to_string())
        ))
        .is_none());

    let reply = client.call("CLEAR_API_KEY");
    let value: serde_json::Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(value["ok"], true);
    assert!(store.saved().is_none());
    assert_eq!(
        router
            .authorize(&onl_service::api::RestApiRequest::new(
                "POST",
                "/api/v1/rules",
                "",
                "{}",
                true,
                Some(new_key.to_string())
            ))
            .unwrap()
            .status_code,
        403
    );
}

#[test]
fn busy_refusal_and_slot_release() {
    let backend = Arc::new(InMemoryBackend::new());
    let server = Arc::new(base_server(backend, false).with_limits(1, 48));
    let running = Running::start(server);
    let first = running.client();
    let reply = first.call("STATUS");
    assert!(!reply.contains("busy"), "{reply}");
    // Hold the first connection open; the next client is told busy.
    let second = running.client();
    let reply = second.call("STATUS");
    assert!(reply.contains("busy"), "{reply}");
    drop(second);
    drop(first);

    // Once the first client hangs up its slot is released.
    let mut last = None;
    for _ in 0..80 {
        let client = running.client();
        let reply = client.call("STATUS");
        if !reply.contains("busy") {
            last = Some(reply);
            break;
        }
        drop(client);
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(last.is_some(), "a slot should free up");
}

#[test]
fn silent_client_is_closed_at_first_line_deadline_and_frees_slot() {
    let backend = Arc::new(InMemoryBackend::new());
    let server = Arc::new(
        base_server(backend, false)
            .with_limits(1, 48)
            .with_first_line_deadline(Duration::from_millis(300)),
    );
    let running = Running::start(server);
    let silent = running.client();
    let start = Instant::now();
    assert!(silent.read_line().is_none(), "server closes without replying");
    assert!(start.elapsed() >= Duration::from_millis(200));
    assert!(start.elapsed() < Duration::from_secs(3));
    drop(silent);

    let mut ok = false;
    for _ in 0..60 {
        let client = running.client();
        let reply = client.call("STATUS");
        if !reply.contains("busy") {
            ok = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(ok);
}

#[test]
fn non_admin_clients_are_capped_while_elevated_clients_get_kept_slots() {
    let backend = Arc::new(InMemoryBackend::new());
    let connections = Arc::new(AtomicUsize::new(0));
    let counter = connections.clone();
    let server = Arc::new(
        PipeServer::new(backend)
            .with_pipe_name(unique_name())
            .with_limits(3, 1)
            .with_first_line_deadline(Duration::from_secs(5))
            // Only the third accepted client looks elevated up front.
            .with_client_is_elevated(Arc::new(move |_| counter.fetch_add(1, Ordering::SeqCst) == 2))
            // After its first line every client is reported as an administrator.
            .with_identify_client(Arc::new(|_| ("BUILTIN\\Administrators".to_string(), true))),
    );
    let running = Running::start(server);
    let _silent = running.client();
    let non_admin = running.client();
    let reply = non_admin.call("STATUS");
    assert!(reply.contains("busy"), "{reply}");
    drop(non_admin);
    let elevated = running.client();
    let reply = elevated.call("STATUS");
    assert!(!reply.contains("busy"), "{reply}");
    assert!(reply.contains("\"running\":true"));
}

#[test]
fn default_identity_reports_the_client_process_and_serves_reads() {
    let backend = Arc::new(InMemoryBackend::new());
    let server = Arc::new(PipeServer::new(backend).with_pipe_name(unique_name()));
    let running = Running::start(server);
    let client = running.client();
    let reply = client.call("STATUS");
    assert!(reply.contains("\"running\":true"), "{reply}");
    // A write command is either allowed (elevated test runner) or refused with admin required.
    let reply = client.call(r#"ADD_RULE {"processName":"pipe-tester"}"#);
    let value: serde_json::Value = serde_json::from_str(&reply).unwrap();
    if let Some(error) = value.get("error") {
        assert_eq!(error.as_str().unwrap(), "unauthorized: admin required");
    } else {
        assert_eq!(value["ok"], true);
    }
}

#[test]
fn stopping_the_server_unblocks_the_accept_loop() {
    let backend = Arc::new(InMemoryBackend::new());
    let server = server_for(backend, false);
    let name = server.pipe_name().to_string();
    let handle = server.start().unwrap();
    let client = TestClient::connect(&name).unwrap();
    assert!(client.call("STATUS").contains("running"));
    let start = Instant::now();
    handle.stop();
    assert!(start.elapsed() < Duration::from_secs(3));
    // A client after stop cannot connect (no listening instance).
    assert!(TestClient::connect(&name).is_err());
    drop(client);
}
