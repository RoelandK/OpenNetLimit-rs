//! The `onl` command dispatcher, ported from `Program.cs`, with injectable backend and console
//! so every command can be tested without a running service.

use crate::api_key::{self, Terminal};
use crate::commands::{
    add_rule_body, ask_answer_body, get_arg, has_flag, pc_limit_body, stats_path,
};
use crate::console;
use crate::diagnose;
use crate::jsonfmt::{pretty_or_raw, OrderedObject};
use crate::pipe::PipeError;
use crate::selftest::{
    self, CancelToken, LoopbackProbe, RestSelfTestService, RunError, SelfTest,
};
use crate::transport::{self, HttpError, HttpMethod, HttpSender};
use crate::winhttp::WinHttpClient;
use serde_json::Value;
use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

pub const USAGE: &str = r#"OpenNetLimit CLI: scriptable bandwidth rule management

Usage: onl <command> [options]

Commands:
  status                          Service status and diagnostics
  snapshot                        Current per-process traffic snapshot
  processes                       Tracked processes
  health                          Liveness check
  selftest [--limit <KB/s>]       Limit this client, measure loopback traffic,
                                  then remove the limit (default 256 KB/s)
  diagnose [--output <file.zip>]  Create a redacted diagnostics zip for bug reports
    [--include-apps]              (API keys and remote IPs are redacted; pass
                                  --include-apps to include app names and rules)
  pause [--stay-paused]           Stop limiting and unload the driver, for games
                                  whose anti-cheat won't start beside it. Exits 2
                                  if the driver is still loaded, and says why.
                                  --stay-paused keeps it paused after a restart
  resume                          Start limiting again

  pc-limit                        Show the whole-PC limit
  pc-limit set                    Cap the whole PC's internet traffic, shared
    [--download <KB/s>]             by every app. A direction left out has no
    [--upload <KB/s>]               cap. Apps with their own limit stay under it
    [--include-lan]                 Count the local network too
  pc-limit off                    Turn the whole-PC limit off

  rules list                      List all bandwidth rules
  rules add --process <name>      Add a bandwidth rule
    | --service <name>              or one on a Windows service (DoSvc, BITS)
    [--download <KB/s>]             Download limit in KB/s
    [--upload <KB/s>]               Upload limit in KB/s
    [--action Limit|Block|Allow]     Rule action (default: Limit)
    [--priority Low|Normal|High]    Its share of the whole-PC limit beside
                                    other apps (High gets 4x Normal, Normal
                                    4x Low). Allow with a priority limits nothing
    [--group <name>]                Assign to a rule group
    [--name <label>]                Human-readable rule name
    [--protocol Tcp|Udp]            Protocol filter
    [--ip <addr or CIDR>]           Remote IP/subnet filter
    [--port <port>]                 Remote port filter
    [--metered-only]                Apply only while the connection is metered
    [--network <name>]              Apply only on this network, by the name
                                    Windows shows. Repeat for more networks
  rules remove <id>               Remove a rule by ID
  rules export                    Export rules as JSON
  rules import <file> [--replace] Import rules from JSON file or stdin

  stats top [--days N] [--limit N] Top processes by bandwidth
  stats hourly [--process <name>] [--csv]  Hourly stats
  stats daily [--process <name>] [--csv]   Daily stats

  groups list                     List rule group names
  groups <name>                   Show rules in a group

  quotas                          Quota states
  connections                     Recent connection log
  connections open [--pid <id>]   Open connections, of one process or all

  ask                             Ask mode: on or off, and what's waiting
  ask on | ask off                Hold programs no rule names off the network
                                  until they're answered
  ask answer <id> allow|once|block|limit [--download <KB/s>] [--upload <KB/s>]
                                  Answer one: allow, block or limit adds a rule;
                                  once lets it through until it exits
  alerts                          Recent alert events

  mcp                             Run a Model Context Protocol (MCP) server on
                                  stdin/stdout for AI agents. Exposes status,
                                  rules, quotas, stats, Ask mode and the PC limit
                                  as MCP tools. The service's HTTP endpoint is
                                  POST <OPENNETLIMIT_API_URL>/mcp: loopback
                                  (127.0.0.1) needs no token, other clients must
                                  send the API key as a Bearer token

  api-key set                     Save the REST API key where only the service can
                                  read it. Pipe the key in, or type it at the
                                  prompt. Needs an Administrator terminal
  api-key set --generate          Make a random key, save it and print it once
  api-key clear                   Remove the saved key

Environment:
  OPENNETLIMIT_API_URL            REST API base URL (default: http://127.0.0.1:47719)
  OPENNETLIMIT_API_KEY            API key for mutations and remote access (optional
                                  when running elevated locally: falls back to the
                                  local Named Pipe automatically)"#;

pub const DEFAULT_BASE_URL: &str = "http://127.0.0.1:47719";

/// The transport a command uses: a REST sender plus the local pipe sender.
pub trait Backend {
    fn http(&self) -> &dyn HttpSender;
    fn send_pipe(
        &self,
        command: &str,
        reply_timeout: Option<Duration>,
    ) -> Result<(bool, String), PipeError>;
}

pub struct RealBackend {
    pub http: WinHttpClient,
}

impl Backend for RealBackend {
    fn http(&self) -> &dyn HttpSender {
        &self.http
    }

    fn send_pipe(
        &self,
        command: &str,
        reply_timeout: Option<Duration>,
    ) -> Result<(bool, String), PipeError> {
        transport::send_pipe_default(command, reply_timeout)
    }
}

pub struct Console {
    pub stdin_redirected: bool,
    pub stdin: Box<dyn Read>,
    pub stdout: Box<dyn Write>,
    pub stderr: Box<dyn Write>,
    pub read_hidden: Box<dyn FnMut(&str) -> Option<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    Http(HttpError),
    SelfTest(String),
    Io(String),
}

type CliResult = Result<i32, CliError>;

pub struct App<'a> {
    pub base_url: String,
    pub api_key: Option<String>,
    pub console: &'a mut Console,
    pub backend: &'a dyn Backend,
    pub http_timeout: Duration,
}

impl<'a> App<'a> {
    pub fn new(
        base_url: String,
        api_key: Option<String>,
        console: &'a mut Console,
        backend: &'a dyn Backend,
    ) -> Self {
        Self {
            base_url,
            api_key,
            console,
            backend,
            http_timeout: Duration::from_secs(100),
        }
    }

    fn pipe_allowed(&self) -> bool {
        transport::can_fallback_to_local_pipe(&self.base_url, self.api_key.as_deref())
    }

    /// Runs one invocation and turns errors into the same stderr output and exit codes as
    /// `Program.Main`'s catch blocks.
    pub fn run(&mut self, args: &[String]) -> i32 {
        if args.is_empty() {
            return self.print_usage();
        }
        let result = match args[0].to_ascii_lowercase().as_str() {
            "status" => self.get_json("/api/v1/status"),
            "snapshot" => self.get_json("/api/v1/snapshot"),
            "processes" => self.get_json("/api/v1/processes"),
            "rules" => self.handle_rules(&args[1..]),
            "stats" => self.handle_stats(&args[1..]),
            "groups" => self.handle_groups(&args[1..]),
            "quotas" => self.get_json("/api/v1/quotas"),
            "connections" => self.handle_connections(&args[1..]),
            "ask" => self.handle_ask(&args[1..]),
            "alerts" => self.get_json("/api/v1/alerts/events"),
            "health" => self.get_json("/health"),
            "selftest" => self.run_self_test(&args[1..]),
            "diagnose" => self.run_diagnose(&args[1..]),
            "pause" => self.pause_engine(&args[1..]),
            "resume" => self.resume_engine(),
            "pc-limit" => self.handle_pc_limit(&args[1..]),
            "api-key" => self.run_api_key(&args[1..]),
            "mcp" => return self.run_mcp(),
            "help" | "--help" | "-h" => return self.print_help(),
            _ => return self.print_usage(),
        };
        match result {
            Ok(code) => code,
            Err(CliError::Http(err)) => {
                let _ = writeln!(self.console.stderr, "Error: {}", err.message);
                let _ = writeln!(self.console.stderr, "Is the OpenNetLimit service running?");
                1
            }
            Err(CliError::SelfTest(message)) => {
                let _ = writeln!(self.console.stderr, "Error: {message}");
                1
            }
            Err(CliError::Io(message)) => {
                let _ = writeln!(self.console.stderr, "Error: {message}");
                1
            }
        }
    }

    /// Prints the usage and exits 1 (no command, unknown command, bad subcommand).
    fn print_usage(&mut self) -> i32 {
        let _ = writeln!(self.console.stdout, "{USAGE}");
        1
    }

    /// `onl help` / `--help` / `-h` prints the usage and succeeds (OpenNetLimit 1.3.1).
    fn print_help(&mut self) -> i32 {
        let _ = writeln!(self.console.stdout, "{USAGE}");
        0
    }

    /// `onl mcp`: serve MCP on stdin/stdout until stdin closes.
    fn run_mcp(&mut self) -> i32 {
        let base_url = self.base_url.clone();
        let api_key = self.api_key.clone();
        let timeout = self.http_timeout;
        crate::mcp::serve_stdio(
            self.backend,
            &base_url,
            api_key.as_deref(),
            &mut *self.console.stdin,
            &mut *self.console.stdout,
            &mut *self.console.stderr,
            timeout,
        )
    }

    fn print_formatted(&mut self, json: &str) {
        let _ = writeln!(self.console.stdout, "{}", pretty_or_raw(json));
    }

    fn send_with_pipe_fallback(
        &mut self,
        method: HttpMethod,
        path: &str,
        body: Option<&str>,
    ) -> Result<(bool, String), CliError> {
        self.send_with_timeout(method, path, body, self.http_timeout)
    }

    fn send_with_timeout(
        &mut self,
        method: HttpMethod,
        path: &str,
        body: Option<&str>,
        timeout: Duration,
    ) -> Result<(bool, String), CliError> {
        let backend = self.backend;
        let pipe_allowed = self.pipe_allowed();
        let send_pipe = |command: &str, reply_timeout: Option<Duration>| {
            backend.send_pipe(command, reply_timeout)
        };
        let reply = transport::send_async(
            backend.http(),
            &self.base_url,
            self.api_key.as_deref(),
            pipe_allowed,
            method,
            path,
            body,
            &send_pipe,
            timeout,
        )
        .map_err(CliError::Http)?;
        if let Some(hint) = &reply.hint {
            let _ = writeln!(self.console.stderr, "{hint}");
        }
        Ok((reply.succeeded, reply.body))
    }

    fn get_json(&mut self, path: &str) -> CliResult {
        let (succeeded, body) = self.send_with_pipe_fallback(HttpMethod::Get, path, None)?;
        self.print_formatted(&body);
        Ok(if succeeded { 0 } else { 1 })
    }

    fn post_json(&mut self, path: &str, body: String) -> CliResult {
        let (succeeded, response) =
            self.send_with_pipe_fallback(HttpMethod::Post, path, Some(&body))?;
        self.print_formatted(&response);
        Ok(if succeeded { 0 } else { 1 })
    }

    fn put_json(&mut self, path: &str, body: String) -> CliResult {
        let (succeeded, response) =
            self.send_with_pipe_fallback(HttpMethod::Put, path, Some(&body))?;
        self.print_formatted(&response);
        Ok(if succeeded { 0 } else { 1 })
    }

    fn delete_json(&mut self, path: &str) -> CliResult {
        let (succeeded, body) = self.send_with_pipe_fallback(HttpMethod::Delete, path, None)?;
        self.print_formatted(&body);
        Ok(if succeeded { 0 } else { 1 })
    }

    fn post_empty(&mut self, path: &str) -> Result<(bool, String), CliError> {
        self.send_with_pipe_fallback(HttpMethod::Post, path, Some(""))
    }

    // ---- rules ----

    fn handle_rules(&mut self, args: &[String]) -> CliResult {
        if args.is_empty() || args[0] == "list" {
            return self.get_json("/api/v1/rules");
        }
        match args[0].to_ascii_lowercase().as_str() {
            "add" => self.add_rule(&args[1..]),
            "remove" | "delete" => self.remove_rule(&args[1..]),
            "export" => self.get_json("/api/v1/rules"),
            "import" => self.import_rules(&args[1..]),
            _ => Ok(self.print_usage()),
        }
    }

    fn add_rule(&mut self, args: &[String]) -> CliResult {
        match add_rule_body(args) {
            Ok(body) => self.post_json("/api/v1/rules", body.pretty()),
            Err(message) => {
                let _ = writeln!(self.console.stderr, "{message}");
                Ok(1)
            }
        }
    }

    fn remove_rule(&mut self, args: &[String]) -> CliResult {
        if args.is_empty() {
            let _ = writeln!(self.console.stderr, "Error: rule ID is required");
            return Ok(1);
        }
        self.delete_json(&format!(
            "/api/v1/rules/{}",
            transport::escape_data_string(&args[0])
        ))
    }

    fn import_rules(&mut self, args: &[String]) -> CliResult {
        const MAX_IMPORT_BYTES: usize = 1024 * 1024; // 1 MB limit matching REST API
        let json: String;
        if !args.is_empty() && Path::new(&args[0]).exists() {
            let meta = std::fs::metadata(&args[0]).map_err(|e| CliError::Io(e.to_string()))?;
            if meta.len() > MAX_IMPORT_BYTES as u64 {
                let _ = writeln!(
                    self.console.stderr,
                    "Error: import file exceeds {}KB limit",
                    MAX_IMPORT_BYTES / 1024
                );
                return Ok(1);
            }
            let bytes = std::fs::read(&args[0]).map_err(|e| CliError::Io(e.to_string()))?;
            json = decode_text_file(&bytes);
        } else {
            let mut raw = Vec::new();
            self.console
                .stdin
                .read_to_end(&mut raw)
                .map_err(|e| CliError::Io(e.to_string()))?;
            let text = strip_bom(&String::from_utf8_lossy(&raw)).to_string();
            if text.chars().count() > MAX_IMPORT_BYTES {
                let _ = writeln!(
                    self.console.stderr,
                    "Error: stdin input exceeds {}KB limit",
                    MAX_IMPORT_BYTES / 1024
                );
                return Ok(1);
            }
            json = text;
        }
        // C# interpolates a bool as "True"/"False".
        let replace = if args.iter().any(|a| a == "--replace") {
            "True"
        } else {
            "False"
        };
        self.post_json(&format!("/api/v1/rules/import?replace={replace}"), json)
    }

    // ---- stats ----

    fn handle_stats(&mut self, args: &[String]) -> CliResult {
        if args.is_empty() {
            return Ok(self.print_usage());
        }
        let Some(path) = stats_path(args) else {
            return Ok(self.print_usage());
        };
        if !path.to_ascii_lowercase().contains("format=csv") {
            return self.get_json(&path);
        }
        let (succeeded, body) = self.send_with_pipe_fallback(HttpMethod::Get, &path, None)?;
        if !succeeded {
            self.print_formatted(&body);
            return Ok(1);
        }
        let _ = self.console.stdout.flush();
        let _ = self.console.stdout.write_all(body.as_bytes());
        let _ = self.console.stdout.flush();
        Ok(0)
    }

    // ---- groups ----

    fn handle_groups(&mut self, args: &[String]) -> CliResult {
        if args.is_empty() || args[0] == "list" {
            return self.get_json("/api/v1/groups");
        }
        let path = format!(
            "/api/v1/groups/{}",
            transport::escape_data_string(&args[0])
        );
        self.get_json(&path)
    }

    // ---- connections ----

    fn handle_connections(&mut self, args: &[String]) -> CliResult {
        if args.is_empty() || args[0].eq_ignore_ascii_case("log") {
            return self.get_json("/api/v1/connections");
        }
        if !args[0].eq_ignore_ascii_case("open") {
            return Ok(self.print_usage());
        }
        let Some(pid) = get_arg(args, "--pid", None) else {
            return self.get_json("/api/v1/connections/open");
        };
        let parsed = if !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()) {
            pid.parse::<u32>().ok()
        } else {
            None
        };
        let Some(process_id) = parsed else {
            let _ = writeln!(
                self.console.stderr,
                "Error: --pid value '{pid}' is not a process ID"
            );
            return Ok(1);
        };
        self.get_json(&format!("/api/v1/connections/open?pid={process_id}"))
    }

    // ---- ask ----

    fn handle_ask(&mut self, args: &[String]) -> CliResult {
        if args.is_empty() || args[0].eq_ignore_ascii_case("status") {
            return self.get_json("/api/v1/ask");
        }
        match args[0].to_ascii_lowercase().as_str() {
            "on" => {
                let mut body = OrderedObject::new();
                body.insert("enabled", Value::from(true));
                self.put_json("/api/v1/ask", body.pretty())
            }
            "off" => {
                let mut body = OrderedObject::new();
                body.insert("enabled", Value::from(false));
                self.put_json("/api/v1/ask", body.pretty())
            }
            "answer" => match ask_answer_body(&args[1..]) {
                Ok(body) => self.post_json("/api/v1/ask/answer", body.pretty()),
                Err(message) => {
                    let _ = writeln!(self.console.stderr, "{message}");
                    Ok(1)
                }
            },
            _ => Ok(self.print_usage()),
        }
    }

    // ---- pc-limit ----

    fn handle_pc_limit(&mut self, args: &[String]) -> CliResult {
        if args.is_empty() || args[0].eq_ignore_ascii_case("show") {
            return self.get_json("/api/v1/pc-limit");
        }
        match args[0].to_ascii_lowercase().as_str() {
            "set" => match pc_limit_body(&args[1..]) {
                Ok(body) => self.put_json("/api/v1/pc-limit", body.pretty()),
                Err(message) => {
                    let _ = writeln!(self.console.stderr, "{message}");
                    Ok(1)
                }
            },
            "off" => self.delete_json("/api/v1/pc-limit"),
            _ => Ok(self.print_usage()),
        }
    }

    // ---- pause / resume ----

    fn pause_engine(&mut self, args: &[String]) -> CliResult {
        let stay = has_flag(args, "--stay-paused");
        let path = format!("/api/v1/engine/pause?stay={stay}");
        let (succeeded, body) = self.post_empty(&path)?;
        self.print_formatted(&body);
        if !succeeded {
            return Ok(1);
        }
        let mut error = &mut self.console.stderr;
        Ok(pause_outcome(&body, &mut error, stay))
    }

    fn resume_engine(&mut self) -> CliResult {
        let (succeeded, body) = self.post_empty("/api/v1/engine/resume")?;
        self.print_formatted(&body);
        if !succeeded {
            return Ok(1);
        }
        let mut error = &mut self.console.stderr;
        Ok(resume_outcome(&body, &mut error))
    }

    // ---- api-key ----

    fn run_api_key(&mut self, args: &[String]) -> CliResult {
        let backend = self.backend;
        let console = &mut *self.console;
        let Console {
            stdin,
            stdout,
            stderr,
            read_hidden,
            stdin_redirected,
        } = console;
        let send_pipe = |command: &str| backend.send_pipe(command, None);
        let mut terminal = Terminal {
            out: &mut **stdout,
            error: &mut **stderr,
            input_redirected: *stdin_redirected,
            input: &mut **stdin,
            read_hidden: &mut **read_hidden,
        };
        Ok(api_key::run(args, &mut terminal, &send_pipe))
    }

    // ---- selftest ----

    fn run_self_test(&mut self, args: &[String]) -> CliResult {
        let limit = get_arg(args, "--limit", Some("256")).unwrap_or_else(|| "256".to_string());
        let parsed = limit.trim().parse::<i64>().ok();
        let Some(limit_kb) = parsed.filter(|kb| *kb > 0) else {
            let _ = writeln!(
                self.console.stderr,
                "Error: --limit value '{limit}' is not a positive number"
            );
            return Ok(1);
        };

        let backend = self.backend;
        let base_url = self.base_url.clone();
        let api_key = self.api_key.clone();
        let pipe_allowed = self.pipe_allowed();
        let send_pipe = |command: &str, reply_timeout: Option<Duration>| {
            backend.send_pipe(command, reply_timeout)
        };
        let service = RestSelfTestService {
            http: backend.http(),
            base_url: &base_url,
            api_key: api_key.as_deref(),
            allow_pipe_fallback: pipe_allowed,
            send_pipe: &send_pipe,
        };
        let probe = LoopbackProbe::new(Duration::from_secs(2), Duration::from_secs(3));
        let process_name = current_process_name();
        let console = &mut *self.console;

        let installed = selftest::install_ctrl_c_handler();
        let outcome = {
            let mut test = SelfTest::new(&service, &probe, &mut *console.stdout, process_name);
            // onl diagnose and the app's bundle pick it up from there.
            test.result_file = Some(std::path::PathBuf::from(diagnose::last_self_test_path()));
            test.run(
                limit_kb.wrapping_mul(1024),
                &CancelToken::default(),
            )
        };
        if installed {
            selftest::remove_ctrl_c_handler();
        }
        match outcome {
            Ok(code) => Ok(code),
            Err(RunError::Cancelled) => {
                let _ = writeln!(console.stderr, "Self test cancelled.");
                Ok(1)
            }
            Err(RunError::SelfTest(message)) => Err(CliError::SelfTest(message)),
        }
    }

    // ---- diagnose ----

    fn run_diagnose(&mut self, args: &[String]) -> CliResult {
        let include_apps = has_flag(args, "--include-apps");
        let output_path = get_arg(args, "--output", None)
            .or_else(|| get_arg(args, "-o", None))
            .unwrap_or_else(diagnose::new_file_name);
        let data_dir = diagnose::service_data_folder();

        let backend = self.backend;
        let base_url = self.base_url.clone();
        let api_key = self.api_key.clone();
        let pipe_allowed = self.pipe_allowed();
        let send_pipe = |command: &str, reply_timeout: Option<Duration>| {
            backend.send_pipe(command, reply_timeout)
        };
        let fetch = |endpoint: &str| -> Result<Option<String>, String> {
            // A service that's down or turns the read down leaves that part out of the bundle,
            // and the bundle's warnings say why.
            let reply = transport::send_async(
                backend.http(),
                &base_url,
                api_key.as_deref(),
                pipe_allowed,
                HttpMethod::Get,
                endpoint,
                None,
                &send_pipe,
                Duration::from_secs(5),
            )
            .map_err(|e| e.message)?;
            if reply.succeeded {
                Ok(Some(reply.body))
            } else {
                Err(reply.body)
            }
        };
        let result = diagnose::create_bundle(
            &output_path,
            include_apps,
            &data_dir,
            &fetch,
            &diagnose::RealSources,
        );
        let console = &mut *self.console;
        match result {
            Ok(result) => {
                let _ = writeln!(
                    console.stdout,
                    "Diagnostics bundle written to: {}",
                    result.output_path
                );
                let _ = writeln!(
                    console.stdout,
                    "Included {} files (API keys, secrets, email addresses, user profile names and remote IPs redacted).",
                    result.entries.len()
                );
                let _ = writeln!(
                    console.stdout,
                    "{}",
                    if include_apps {
                        "App names/rules were included (--include-apps)."
                    } else {
                        "App names/paths and rules were omitted (pass --include-apps to include them)."
                    }
                );
                for warning in &result.warnings {
                    let _ = writeln!(console.stderr, "Note: {warning}");
                }
                Ok(0)
            }
            Err(message) => Err(CliError::Io(message)),
        }
    }
}

/// `Process.GetCurrentProcess().ProcessName`: the executable's file name without ".exe".
pub fn current_process_name() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "onl".to_string())
}

fn strip_bom(text: &str) -> &str {
    text.strip_prefix('\u{feff}').unwrap_or(text)
}

/// Reads a text file the way `File.ReadAllText` does: BOM-aware UTF-8/UTF-16, UTF-8 otherwise.
fn decode_text_file(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(&bytes[3..]).into_owned();
    }
    if bytes.starts_with(&[0xFF, 0xFE]) && !bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

// ---------------------------------------------------------------------------------------------
// Engine pause / resume outcome logic (`PauseOutcome`, `ResumeOutcome`)
// ---------------------------------------------------------------------------------------------

fn try_parse_status(json: &str, error: &mut dyn Write) -> Option<Value> {
    match serde_json::from_str::<Value>(json) {
        Ok(value) if value.is_object() => Some(value),
        _ => {
            let _ = writeln!(error, "Error: the service's answer wasn't a status.");
            None
        }
    }
}

fn is_true(status: &Value, name: &str) -> bool {
    status.get(name) == Some(&Value::Bool(true))
}

fn text(status: &Value, name: &str) -> Option<String> {
    match status.get(name) {
        Some(Value::String(s)) => Some(s.clone()),
        _ => None,
    }
}

/// 0 when paused with the driver unloaded, 2 when paused but the driver is still loaded (why
/// goes to stderr), 1 when the engine isn't paused. A stay-paused choice the service couldn't
/// save or clear gets a warning on stderr.
pub fn pause_outcome(status_json: &str, error: &mut dyn Write, stay_requested: bool) -> i32 {
    let Some(status) = try_parse_status(status_json, error) else {
        return 1;
    };
    if !is_true(&status, "paused") {
        let line = format!(
            "Error: the engine isn't paused. {}",
            text(&status, "engineError").unwrap_or_default()
        );
        let _ = writeln!(error, "{}", line.trim_end());
        return 1;
    }
    let stay_paused = is_true(&status, "stayPaused");
    if stay_requested && !stay_paused {
        let _ = writeln!(
            error,
            "Warning: paused, but the choice to stay paused couldn't be saved, so the pause ends when the service restarts."
        );
    } else if !stay_requested && stay_paused {
        let _ = writeln!(
            error,
            "Warning: paused, but an earlier choice to stay paused couldn't be cleared, so the engine stays paused after a restart until you run `onl resume`."
        );
    }
    if let Some(reason) = text(&status, "driverLoadedReason") {
        let _ = writeln!(error, "{reason}");
        return 2;
    }
    0
}

/// 0 when the engine runs again, 1 (with why on stderr) when it doesn't. A stay-paused choice
/// the service couldn't clear gets a warning on stderr.
pub fn resume_outcome(status_json: &str, error: &mut dyn Write) -> i32 {
    let Some(status) = try_parse_status(status_json, error) else {
        return 1;
    };
    if is_true(&status, "running") {
        if is_true(&status, "stayPaused") {
            let _ = writeln!(
                error,
                "Warning: resumed, but the choice to stay paused couldn't be cleared, so the engine comes up paused again after a restart."
            );
        }
        return 0;
    }
    let line = format!(
        "Error: the engine didn't start. {}",
        text(&status, "engineError").unwrap_or_default()
    );
    let _ = writeln!(error, "{}", line.trim_end());
    1
}

/// Runs the CLI against the real Windows service (REST over WinHTTP + local named pipe).
pub fn run(args: &[String]) -> i32 {
    let base_url =
        std::env::var("OPENNETLIMIT_API_URL").unwrap_or_else(|_| DEFAULT_BASE_URL.to_string());
    let api_key = std::env::var("OPENNETLIMIT_API_KEY").ok();
    let backend = RealBackend {
        http: WinHttpClient::new(),
    };
    let read_hidden: Box<dyn FnMut(&str) -> Option<String>> =
        Box::new(console::read_hidden_line as fn(&str) -> Option<String>);
    let mut console = Console {
        stdin_redirected: console::stdin_is_redirected(),
        stdin: Box::new(std::io::stdin()),
        stdout: Box::new(std::io::stdout()),
        stderr: Box::new(std::io::stderr()),
        read_hidden,
    };
    let mut app = App::new(base_url, api_key, &mut console, &backend);
    app.run(args)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::HttpReply;
    use crate::zip;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[derive(Clone, Default)]
    struct SharedBuf(Rc<RefCell<Vec<u8>>>);

    impl SharedBuf {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.borrow()).into_owned()
        }
    }

    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.borrow_mut().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct MockBackend {
        status: u16,
        body: String,
        http_error: Option<HttpError>,
        http_calls: RefCell<Vec<(HttpMethod, String, Option<String>, Option<String>)>>,
        pipe: RefCell<Box<dyn FnMut(&str) -> Result<(bool, String), PipeError>>>,
        pipe_calls: RefCell<Vec<String>>,
        pipe_timeouts: RefCell<Vec<Option<Duration>>>,
    }

    impl MockBackend {
        fn ok(body: &str) -> Self {
            Self {
                status: 200,
                body: body.to_string(),
                http_error: None,
                http_calls: RefCell::new(Vec::new()),
                pipe: RefCell::new(Box::new(|_| {
                    Err(PipeError::ConnectTimeout)
                })),
                pipe_calls: RefCell::new(Vec::new()),
                pipe_timeouts: RefCell::new(Vec::new()),
            }
        }
        fn status(status: u16, body: &str) -> Self {
            Self {
                status,
                ..Self::ok(body)
            }
        }
        fn http_down(message: &str) -> Self {
            Self {
                http_error: Some(HttpError::new(message)),
                ..Self::ok("")
            }
        }
        fn with_pipe(self, f: impl FnMut(&str) -> Result<(bool, String), PipeError> + 'static) -> Self {
            *self.pipe.borrow_mut() = Box::new(f);
            self
        }
        fn http_count(&self) -> usize {
            self.http_calls.borrow().len()
        }
    }

    impl HttpSender for MockBackend {
        fn send(
            &self,
            method: HttpMethod,
            url: &str,
            api_key: Option<&str>,
            body: Option<&str>,
            _timeout: Duration,
        ) -> Result<HttpReply, HttpError> {
            self.http_calls.borrow_mut().push((
                method,
                url.to_string(),
                api_key.map(str::to_string),
                body.map(str::to_string),
            ));
            if let Some(err) = &self.http_error {
                return Err(err.clone());
            }
            Ok(HttpReply {
                status: self.status,
                body: self.body.clone(),
            })
        }
    }

    impl Backend for MockBackend {
        fn http(&self) -> &dyn HttpSender {
            self
        }
        fn send_pipe(
            &self,
            command: &str,
            reply_timeout: Option<Duration>,
        ) -> Result<(bool, String), PipeError> {
            self.pipe_calls.borrow_mut().push(command.to_string());
            self.pipe_timeouts.borrow_mut().push(reply_timeout);
            (self.pipe.borrow_mut())(command)
        }
    }

    struct Run {
        code: i32,
        out: String,
        err: String,
        backend: MockBackend,
    }

    fn run_with(
        args: &[&str],
        backend: MockBackend,
        api_key: Option<&str>,
        base_url: &str,
        stdin: &str,
    ) -> Run {
        let out = SharedBuf::default();
        let err = SharedBuf::default();
        let mut console = Console {
            stdin_redirected: true,
            stdin: Box::new(std::io::Cursor::new(stdin.as_bytes().to_vec())),
            stdout: Box::new(out.clone()),
            stderr: Box::new(err.clone()),
            read_hidden: Box::new(|_| None),
        };
        let mut app = App::new(
            base_url.to_string(),
            api_key.map(str::to_string),
            &mut console,
            &backend,
        );
        let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let code = app.run(&owned);
        Run {
            code,
            out: out.text(),
            err: err.text(),
            backend,
        }
    }

    fn run(args: &[&str], backend: MockBackend) -> Run {
        run_with(args, backend, None, DEFAULT_BASE_URL, "")
    }

    #[test]
    fn no_args_and_unknown_command_exit_one_while_help_exits_zero() {
        for (args, expected) in [
            (vec![], 1),
            (vec!["bogus"], 1),
            (vec!["help"], 0),
            (vec!["--help"], 0),
            (vec!["-h"], 0),
        ] {
            let r = run(&args, MockBackend::ok("{}"));
            assert_eq!(r.code, expected, "{args:?}");
            assert!(r.out.starts_with("OpenNetLimit CLI: scriptable bandwidth rule management\n"), "{args:?}");
            assert!(r.out.contains("Usage: onl <command> [options]"));
            assert!(r.out.ends_with("local Named Pipe automatically)\n"));
            assert_eq!(r.err, "");
            assert_eq!(r.backend.http_count(), 0);
        }
    }

    #[test]
    fn status_formats_json_and_returns_zero() {
        let r = run(&["status"], MockBackend::ok(r#"{"running":true,"activeRules":3}"#));
        assert_eq!(r.code, 0);
        assert_eq!(r.out, "{\n  \"running\": true,\n  \"activeRules\": 3\n}\n");
        assert_eq!(r.err, "");
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].0, HttpMethod::Get);
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/api/v1/status");
    }

    #[test]
    fn command_dispatch_maps_aliases_and_reads() {
        let cases: [(&[&str], &str, HttpMethod); 9] = [
            (&["snapshot"], "/api/v1/snapshot", HttpMethod::Get),
            (&["processes"], "/api/v1/processes", HttpMethod::Get),
            (&["quotas"], "/api/v1/quotas", HttpMethod::Get),
            (&["alerts"], "/api/v1/alerts/events", HttpMethod::Get),
            (&["health"], "/health", HttpMethod::Get),
            (&["STATUS"], "/api/v1/status", HttpMethod::Get),
            (&["rules"], "/api/v1/rules", HttpMethod::Get),
            (&["rules", "list"], "/api/v1/rules", HttpMethod::Get),
            (&["rules", "export"], "/api/v1/rules", HttpMethod::Get),
        ];
        for (args, path, method) in cases {
            let r = run(args, MockBackend::ok("{}"));
            assert_eq!(r.code, 0, "{args:?}");
            let calls = r.backend.http_calls.borrow();
            assert_eq!(calls.len(), 1, "{args:?}");
            assert_eq!(calls[0].0, method, "{args:?}");
            assert_eq!(calls[0].1, format!("http://127.0.0.1:47719{path}"), "{args:?}");
        }
    }

    #[test]
    fn invalid_json_body_is_printed_raw() {
        let r = run(&["status"], MockBackend::ok("plain text answer"));
        assert_eq!(r.code, 0);
        assert_eq!(r.out, "plain text answer\n");
    }

    #[test]
    fn non_success_http_still_prints_body_and_exits_one() {
        let r = run(
            &["status"],
            MockBackend::status(500, r#"{"error":"engine down"}"#),
        );
        assert_eq!(r.code, 1);
        assert_eq!(r.out, "{\n  \"error\": \"engine down\"\n}\n");
        assert_eq!(r.err, "");
    }

    #[test]
    fn rest_down_falls_back_to_pipe_for_reads() {
        let backend = MockBackend::http_down("refused").with_pipe(|cmd| {
            assert_eq!(cmd, "STATUS");
            Ok((true, r#"{"running":true}"#.to_string()))
        });
        let r = run(&["status"], backend);
        assert_eq!(r.code, 0);
        assert_eq!(r.out, "{\n  \"running\": true\n}\n");
        assert_eq!(*r.backend.pipe_calls.borrow(), vec!["STATUS".to_string()]);
        assert_eq!(r.backend.pipe_timeouts.borrow()[0], None);
    }

    #[test]
    fn rest_and_pipe_down_says_is_the_service_running() {
        let r = run(
            &["status"],
            MockBackend::http_down("No connection could be made because the target machine actively refused it. (127.0.0.1:47719)"),
        );
        assert_eq!(r.code, 1);
        assert_eq!(r.out, "");
        assert_eq!(
            r.err,
            "Error: No connection could be made because the target machine actively refused it. (127.0.0.1:47719)\nIs the OpenNetLimit service running?\n"
        );
    }

    #[test]
    fn explicit_api_key_is_sent_and_disables_pipe_fallback() {
        let r = run_with(
            &["status"],
            MockBackend::http_down("refused"),
            Some("my-key"),
            DEFAULT_BASE_URL,
            "",
        );
        assert_eq!(r.code, 1);
        assert!(r.backend.pipe_calls.borrow().is_empty());
        assert_eq!(r.backend.http_calls.borrow()[0].2.as_deref(), Some("my-key"));
    }

    #[test]
    fn rules_add_on_key_refusal_goes_over_pipe_with_compact_body() {
        let backend = MockBackend::status(403, r#"{"error":"api key not configured"}"#).with_pipe(
            |cmd| {
                assert_eq!(cmd, r#"ADD_RULE {"processName":"steam","downloadBytesPerSecond":524288,"action":"Limit"}"#);
                Ok((true, r#"{"id":"abc"}"#.to_string()))
            },
        );
        let r = run(
            &["rules", "add", "--process", "steam", "--download", "512"],
            backend,
        );
        assert_eq!(r.code, 0);
        assert_eq!(r.out, "{\n  \"id\": \"abc\"\n}\n");
        assert_eq!(r.err, "");
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].0, HttpMethod::Post);
        let sent_body: Value = serde_json::from_str(calls[0].3.as_deref().unwrap()).unwrap();
        assert_eq!(sent_body["processName"], "steam");
        assert_eq!(sent_body["downloadBytesPerSecond"], 524288);
    }

    #[test]
    fn pipe_admin_refusal_prints_body_and_admin_hint_on_stderr() {
        let backend = MockBackend::status(403, r#"{"error":"api key not configured"}"#).with_pipe(
            |_| Ok((false, r#"{"error":"unauthorized: admin required"}"#.to_string())),
        );
        let r = run(&["rules", "remove", "abc"], backend);
        assert_eq!(r.code, 1);
        assert_eq!(r.err, format!("{}\n", transport::ADMIN_HINT));
        assert_eq!(r.out, "{\n  \"error\": \"unauthorized: admin required\"\n}\n");
        assert_eq!(*r.backend.pipe_calls.borrow(), vec!["REMOVE_RULE abc".to_string()]);
    }

    #[test]
    fn key_refusal_without_pipe_allowed_prints_key_hint() {
        let r = run_with(
            &["pc-limit", "off"],
            MockBackend::status(403, r#"{"error":"api key not configured"}"#),
            Some("k"),
            DEFAULT_BASE_URL,
            "",
        );
        assert_eq!(r.code, 1);
        assert_eq!(r.err, format!("{}\n", transport::KEY_HINT));
        assert_eq!(r.out, "{\n  \"error\": \"api key not configured\"\n}\n");
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].0, HttpMethod::Delete);
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/api/v1/pc-limit");
    }

    #[test]
    fn remote_base_url_disables_pipe_fallback() {
        let r = run_with(
            &["status"],
            MockBackend::http_down("refused"),
            None,
            "http://192.168.1.10:47719",
            "",
        );
        assert_eq!(r.code, 1);
        assert!(r.backend.pipe_calls.borrow().is_empty());
    }

    #[test]
    fn rules_add_validation_errors_go_to_stderr_without_requests() {
        let cases: [(&[&str], &str); 6] = [
            (&["rules", "add"], "Error: give --process or --service (one of them)"),
            (&["rules", "add", "--process", "a", "--service", "b"], "Error: give --process or --service (one of them)"),
            (&["rules", "add", "--process", "a", "--download", "x"], "Error: --download value 'x' is not a valid number"),
            (&["rules", "add", "--process", "a", "--upload", "x"], "Error: --upload value 'x' is not a valid number"),
            (&["rules", "add", "--process", "a", "--priority", "x"], "Error: --priority value 'x' isn't Low, Normal or High"),
            (&["rules", "add", "--process", "a", "--port", "x"], "Error: --port value 'x' is not a valid number"),
        ];
        for (args, expected) in cases {
            let r = run(args, MockBackend::ok("{}"));
            assert_eq!(r.code, 1, "{args:?}");
            assert_eq!(r.err, format!("{expected}\n"), "{args:?}");
            assert_eq!(r.out, "");
            assert_eq!(r.backend.http_count(), 0, "{args:?}");
        }
    }

    #[test]
    fn rules_add_full_flags_posts_expected_pretty_body() {
        let r = run(
            &[
                "rules", "add", "--process", "zoom", "--action", "Allow", "--priority", "High",
                "--name", "Zoom", "--metered-only", "--network", "Home WiFi",
            ],
            MockBackend::ok("{}"),
        );
        assert_eq!(r.code, 0);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/api/v1/rules");
        let body = calls[0].3.clone().unwrap();
        assert_eq!(
            body,
            "{\n  \"processName\": \"zoom\",\n  \"action\": \"Allow\",\n  \"trafficPriority\": \"High\",\n  \"name\": \"Zoom\",\n  \"meteredOnly\": true,\n  \"networkNames\": [\n    \"Home WiFi\"\n  ]\n}"
        );
    }

    #[test]
    fn rules_add_network_without_name_errors() {
        let r = run(&["rules", "add", "--process", "a", "--network"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert!(r.err.contains("--network needs the network's name"));
    }

    #[test]
    fn rules_remove_requires_id_and_escapes_it() {
        let r = run(&["rules", "remove"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert_eq!(r.err, "Error: rule ID is required\n");
        let r = run(&["rules", "delete", "a b/c"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].0, HttpMethod::Delete);
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/api/v1/rules/a%20b%2Fc");
    }

    #[test]
    fn rules_unknown_subcommand_prints_usage() {
        let r = run(&["rules", "update"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert!(r.out.starts_with("OpenNetLimit CLI:"));
        assert_eq!(r.backend.http_count(), 0);
    }

    #[test]
    fn rules_import_reads_stdin_and_sends_replace_false() {
        let r = run_with(
            &["rules", "import"],
            MockBackend::ok(r#"{"imported":2}"#),
            None,
            DEFAULT_BASE_URL,
            r#"[{"processName":"a"}]"#,
        );
        assert_eq!(r.code, 0);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].0, HttpMethod::Post);
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/api/v1/rules/import?replace=False");
        assert_eq!(calls[0].3.as_deref(), Some(r#"[{"processName":"a"}]"#));
    }

    #[test]
    fn rules_import_reads_file_and_honors_case_sensitive_replace_flag() {
        let tmp = std::env::temp_dir().join(format!("onl-cli-import-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let file = tmp.join("rules.json");
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(br#"[{"processName":"fromfile"}]"#);
        std::fs::write(&file, bytes).unwrap();
        let r = run(
            &["rules", "import", file.to_str().unwrap(), "--replace"],
            MockBackend::ok("{}"),
        );
        assert_eq!(r.code, 0);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/api/v1/rules/import?replace=True");
        assert_eq!(calls[0].3.as_deref(), Some(r#"[{"processName":"fromfile"}]"#));
        drop(calls);
        // --REPLACE is not the flag C# checks (args.Contains("--replace") is case-sensitive).
        let r = run(&["rules", "import", file.to_str().unwrap(), "--REPLACE"], MockBackend::ok("{}"));
        assert_eq!(r.backend.http_calls.borrow()[0].1, "http://127.0.0.1:47719/api/v1/rules/import?replace=False");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn rules_import_rejects_oversized_file_and_stdin() {
        let tmp = std::env::temp_dir().join(format!("onl-cli-import-big-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let file = tmp.join("big.json");
        std::fs::write(&file, vec![b' '; 1024 * 1024 + 1]).unwrap();
        let r = run(&["rules", "import", file.to_str().unwrap()], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert_eq!(r.err, "Error: import file exceeds 1024KB limit\n");
        assert_eq!(r.backend.http_count(), 0);
        let _ = std::fs::remove_dir_all(&tmp);

        let big = "x".repeat(1024 * 1024 + 1);
        let r = run_with(&["rules", "import"], MockBackend::ok("{}"), None, DEFAULT_BASE_URL, &big);
        assert_eq!(r.code, 1);
        assert_eq!(r.err, "Error: stdin input exceeds 1024KB limit\n");
        assert_eq!(r.backend.http_count(), 0);
    }

    #[test]
    fn rules_import_accepts_exactly_one_megabyte() {
        let data = " ".repeat(1024 * 1024);
        let r = run_with(&["rules", "import"], MockBackend::ok("{}"), None, DEFAULT_BASE_URL, &data);
        assert_eq!(r.code, 0);
        assert_eq!(r.backend.http_calls.borrow().len(), 1);
    }

    #[test]
    fn stats_json_uses_get_and_csv_writes_raw_utf8() {
        let r = run(&["stats", "top", "--days", "30", "--limit", "5"], MockBackend::ok(r#"{"rows":[]}"#));
        assert_eq!(r.code, 0);
        assert_eq!(r.out, "{\n  \"rows\": []\n}\n");
        assert_eq!(
            r.backend.http_calls.borrow()[0].1,
            "http://127.0.0.1:47719/api/v1/stats/top?days=30&limit=5"
        );

        let csv_body = "process_name,period,bytes_received,bytes_sent\ncaf\u{e9},2026-12-19 10:00,1,2\n";
        let r = run_with(
            &["stats", "daily", "--process", "caf\u{e9}", "--csv"],
            MockBackend::ok(csv_body),
            Some("key"),
            DEFAULT_BASE_URL,
            "",
        );
        assert_eq!(r.code, 0);
        assert_eq!(r.out, csv_body); // raw, no extra newline
        assert_eq!(
            r.backend.http_calls.borrow()[0].1,
            "http://127.0.0.1:47719/api/v1/stats/daily?processName=caf%C3%A9&days=30&format=csv"
        );
    }

    #[test]
    fn stats_csv_failure_prints_formatted_body_and_exits_one() {
        let r = run_with(
            &["stats", "hourly", "--csv"],
            MockBackend::status(400, r#"{"error":"csv unavailable"}"#),
            Some("key"),
            DEFAULT_BASE_URL,
            "",
        );
        assert_eq!(r.code, 1);
        assert_eq!(r.out, "{\n  \"error\": \"csv unavailable\"\n}\n");
    }

    #[test]
    fn stats_unknown_subcommand_prints_usage() {
        for args in [vec!["stats"], vec!["stats", "weekly"]] {
            let r = run(&args, MockBackend::ok("{}"));
            assert_eq!(r.code, 1);
            assert!(r.out.starts_with("OpenNetLimit CLI:"));
            assert_eq!(r.backend.http_count(), 0);
        }
    }

    #[test]
    fn groups_list_and_named_group_escaping() {
        let r = run(&["groups"], MockBackend::ok("[]"));
        assert_eq!(r.code, 0);
        assert_eq!(r.backend.http_calls.borrow()[0].1, "http://127.0.0.1:47719/api/v1/groups");

        let r = run(&["groups", "list"], MockBackend::ok("[]"));
        assert_eq!(r.backend.http_calls.borrow()[0].1, "http://127.0.0.1:47719/api/v1/groups");

        let r = run(&["groups", "My Games"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0);
        assert_eq!(
            r.backend.http_calls.borrow()[0].1,
            "http://127.0.0.1:47719/api/v1/groups/My%20Games"
        );
        // "LIST" isn't "list": it's looked up as a group name.
        let r = run(&["groups", "LIST"], MockBackend::ok("{}"));
        assert_eq!(
            r.backend.http_calls.borrow()[0].1,
            "http://127.0.0.1:47719/api/v1/groups/LIST"
        );
    }

    #[test]
    fn connections_log_open_and_pid_validation() {
        let r = run(&["connections"], MockBackend::ok("[]"));
        assert_eq!(r.backend.http_calls.borrow()[0].1, "http://127.0.0.1:47719/api/v1/connections");
        let r = run(&["connections", "LOG"], MockBackend::ok("[]"));
        assert_eq!(r.backend.http_calls.borrow()[0].1, "http://127.0.0.1:47719/api/v1/connections");
        let r = run(&["connections", "open"], MockBackend::ok("[]"));
        assert_eq!(r.code, 0);
        assert_eq!(r.backend.http_calls.borrow()[0].1, "http://127.0.0.1:47719/api/v1/connections/open");
        let r = run(&["connections", "open", "--pid", "0123"], MockBackend::ok("[]"));
        assert_eq!(r.code, 0);
        assert_eq!(r.backend.http_calls.borrow()[0].1, "http://127.0.0.1:47719/api/v1/connections/open?pid=123");
        for bad in ["abc", "-1", "1.5", "", " 5"] {
            let r = run(&["connections", "open", "--pid", bad], MockBackend::ok("[]"));
            assert_eq!(r.code, 1, "{bad:?}");
            assert_eq!(r.err, format!("Error: --pid value '{bad}' is not a process ID\n"));
            assert_eq!(r.backend.http_count(), 0);
        }
        let r = run(&["connections", "bogus"], MockBackend::ok("[]"));
        assert_eq!(r.code, 1);
        assert!(r.out.starts_with("OpenNetLimit CLI:"));
    }

    #[test]
    fn ask_status_on_off_and_answer() {
        let r = run(&["ask"], MockBackend::ok(r#"{"enabled":false}"#));
        assert_eq!(r.code, 0);
        assert_eq!(r.backend.http_calls.borrow()[0].1, "http://127.0.0.1:47719/api/v1/ask");
        let r = run(&["ask", "status"], MockBackend::ok("{}"));
        assert_eq!(r.backend.http_calls.borrow()[0].0, HttpMethod::Get);

        let r = run(&["ask", "on"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].0, HttpMethod::Put);
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/api/v1/ask");
        assert_eq!(calls[0].3.as_deref(), Some("{\n  \"enabled\": true\n}"));
        drop(calls);

        let r = run(&["ask", "OFF"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0);
        assert_eq!(r.backend.http_calls.borrow()[0].3.as_deref(), Some("{\n  \"enabled\": false\n}"));

        let id = "7d3c1c55-1f0e-4a43-9a32-2f3f1b0f5a10";
        let r = run(
            &["ask", "answer", id, "limit", "--download", "512"],
            MockBackend::ok("{}"),
        );
        assert_eq!(r.code, 0);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].0, HttpMethod::Post);
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/api/v1/ask/answer");
        let body: Value = serde_json::from_str(calls[0].3.as_deref().unwrap()).unwrap();
        assert_eq!(body["id"], id);
        assert_eq!(body["choice"], "Limit");
        assert_eq!(body["downloadBytesPerSecond"], 524288);
        assert_eq!(body["uploadBytesPerSecond"], 0);
        drop(calls);

        let r = run(&["ask", "answer", id, "block"], MockBackend::ok("{}"));
        let body: Value = serde_json::from_str(r.backend.http_calls.borrow()[0].3.as_deref().unwrap()).unwrap();
        assert_eq!(body["choice"], "Block");
        assert!(body.get("downloadBytesPerSecond").is_none());

        let r = run(&["ask", "answer", "bad"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert!(r.err.contains("give the prompt's id"));
        assert_eq!(r.backend.http_count(), 0);

        let r = run(&["ask", "answer", id, "limit"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert!(r.err.contains("a limit needs --download"));
        assert_eq!(r.backend.http_count(), 0);

        let r = run(&["ask", "maybe"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert!(r.out.starts_with("OpenNetLimit CLI:"));
    }

    #[test]
    fn pc_limit_show_set_off() {
        let r = run(&["pc-limit"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0);
        assert_eq!(r.backend.http_calls.borrow()[0].1, "http://127.0.0.1:47719/api/v1/pc-limit");
        let r = run(&["pc-limit", "SHOW"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0);
        assert_eq!(r.backend.http_calls.borrow()[0].0, HttpMethod::Get);

        let r = run(
            &["pc-limit", "set", "--download", "1024", "--include-lan"],
            MockBackend::ok("{}"),
        );
        assert_eq!(r.code, 0);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].0, HttpMethod::Put);
        assert_eq!(
            calls[0].3.as_deref(),
            Some("{\n  \"downloadBytesPerSecond\": 1048576,\n  \"uploadBytesPerSecond\": 0,\n  \"includeLan\": true\n}")
        );
        drop(calls);

        let r = run(&["pc-limit", "set", "--include-lan"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert_eq!(
            r.err,
            "Error: give --download, --upload or both. To turn the limit off, run `onl pc-limit off`.\n"
        );
        assert_eq!(r.backend.http_count(), 0);

        let r = run(&["pc-limit", "off"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].0, HttpMethod::Delete);
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/api/v1/pc-limit");
        drop(calls);

        let r = run(&["pc-limit", "bogus"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert!(r.out.starts_with("OpenNetLimit CLI:"));
    }

    #[test]
    fn pause_success_and_stay_flag_in_request() {
        let r = run(
            &["pause", "--stay-paused"],
            MockBackend::ok(r#"{"paused":true,"stayPaused":true,"driverLoadedReason":null}"#),
        );
        assert_eq!(r.code, 0);
        assert_eq!(r.err, "");
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].0, HttpMethod::Post);
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/api/v1/engine/pause?stay=true");
        assert_eq!(calls[0].3.as_deref(), Some("")); // PostEmpty sends an empty body
        drop(calls);

        let r = run(
            &["pause"],
            MockBackend::ok(r#"{"paused":true,"stayPaused":false,"driverLoadedReason":null}"#),
        );
        assert_eq!(r.code, 0);
        assert_eq!(
            r.backend.http_calls.borrow()[0].1,
            "http://127.0.0.1:47719/api/v1/engine/pause?stay=false"
        );
    }

    #[test]
    fn pause_with_driver_still_loaded_exits_two_and_prints_reason() {
        let r = run(
            &["pause"],
            MockBackend::ok(r#"{"paused":true,"driverLoadedReason":"wireguard.exe has it open."}"#),
        );
        assert_eq!(r.code, 2);
        assert_eq!(r.out, "{\n  \"paused\": true,\n  \"driverLoadedReason\": \"wireguard.exe has it open.\"\n}\n");
        assert_eq!(r.err, "wireguard.exe has it open.\n");
    }

    #[test]
    fn pause_when_not_paused_exits_one() {
        let r = run(
            &["pause"],
            MockBackend::ok(r#"{"paused":false,"engineError":"Run as administrator."}"#),
        );
        assert_eq!(r.code, 1);
        assert_eq!(r.err, "Error: the engine isn't paused. Run as administrator.\n");
    }

    #[test]
    fn pause_failure_response_does_not_run_outcome_logic() {
        let r = run(
            &["pause"],
            MockBackend::status(400, r#"{"error":"not paused"}"#),
        );
        assert_eq!(r.code, 1);
        assert_eq!(r.err, "");
        assert_eq!(r.out, "{\n  \"error\": \"not paused\"\n}\n");
    }

    #[test]
    fn pause_and_resume_use_pipe_when_rest_down() {
        let backend = MockBackend::http_down("refused").with_pipe(|cmd| {
            if cmd.starts_with("PAUSE") {
                Ok((true, r#"{"paused":true,"driverLoadedReason":null}"#.to_string()))
            } else {
                Ok((true, r#"{"running":true}"#.to_string()))
            }
        });
        let r = run(&["pause"], backend);
        assert_eq!(r.code, 0);
        assert_eq!(*r.backend.pipe_calls.borrow(), vec!["PAUSE {\"stayPaused\":false}".to_string()]);

        let backend = MockBackend::http_down("refused").with_pipe(|cmd| {
            assert_eq!(cmd, "RESUME");
            Ok((true, r#"{"running":true,"stayPaused":false}"#.to_string()))
        });
        let r = run(&["resume"], backend);
        assert_eq!(r.code, 0);
        assert_eq!(*r.backend.pipe_calls.borrow(), vec!["RESUME".to_string()]);
    }

    #[test]
    fn resume_success_warning_and_failure() {
        let r = run(&["resume"], MockBackend::ok(r#"{"running":true,"paused":false}"#));
        assert_eq!(r.code, 0);
        assert_eq!(r.err, "");
        assert_eq!(
            r.backend.http_calls.borrow()[0].1,
            "http://127.0.0.1:47719/api/v1/engine/resume"
        );

        let r = run(&["resume"], MockBackend::ok(r#"{"running":true,"stayPaused":true}"#));
        assert_eq!(r.code, 0);
        assert!(r.err.contains("comes up paused again after a restart"));

        let r = run(
            &["resume"],
            MockBackend::ok(r#"{"running":false,"engineError":"Close wireguard.exe."}"#),
        );
        assert_eq!(r.code, 1);
        assert_eq!(r.err, "Error: the engine didn't start. Close wireguard.exe.\n");
    }

    // Direct ports of CliEngineControlTests.

    fn pause_code(json: &str, stay: bool) -> (i32, String) {
        let mut err: Vec<u8> = Vec::new();
        let code = pause_outcome(json, &mut err, stay);
        (code, String::from_utf8_lossy(&err).into_owned())
    }

    fn resume_code(json: &str) -> (i32, String) {
        let mut err: Vec<u8> = Vec::new();
        let code = resume_outcome(json, &mut err);
        (code, String::from_utf8_lossy(&err).into_owned())
    }

    #[test]
    fn paused_driver_unloaded_exits_zero_quietly() {
        let (code, err) = pause_code(r#"{"paused":true,"driverLoadedReason":null}"#, false);
        assert_eq!(code, 0);
        assert_eq!(err, "");
    }

    #[test]
    fn paused_driver_still_loaded_exits_two_and_says_why() {
        let (code, err) = pause_code(r#"{"paused":true,"driverLoadedReason":"wireguard.exe has it open."}"#, false);
        assert_eq!(code, 2);
        assert!(err.contains("wireguard.exe has it open."));
    }

    #[test]
    fn not_paused_exits_one_with_the_engine_error() {
        let (code, err) = pause_code(r#"{"paused":false,"engineError":"Run as administrator."}"#, false);
        assert_eq!(code, 1);
        assert_eq!(err, "Error: the engine isn't paused. Run as administrator.\n");
        let (code, err) = pause_code(r#"{"paused":false}"#, false);
        assert_eq!(code, 1);
        assert_eq!(err, "Error: the engine isn't paused.\n");
    }

    #[test]
    fn stay_paused_asked_but_not_saved_warns_that_the_pause_ends_on_restart() {
        let (code, err) = pause_code(r#"{"paused":true,"stayPaused":false}"#, true);
        assert_eq!(code, 0);
        assert!(err.contains("ends when the service restarts"));
    }

    #[test]
    fn stay_paused_not_asked_but_still_saved_warns_that_it_stays_paused() {
        let (code, err) = pause_code(r#"{"paused":true,"stayPaused":true}"#, false);
        assert_eq!(code, 0);
        assert!(err.contains("stays paused after a restart"));
    }

    #[test]
    fn stay_warning_and_driver_reason_both_appear() {
        let (code, err) = pause_code(r#"{"paused":true,"stayPaused":false,"driverLoadedReason":"held"}"#, true);
        assert_eq!(code, 2);
        assert!(err.contains("couldn't be saved"));
        assert!(err.ends_with("held\n"));
    }

    #[test]
    fn resumed_exits_zero() {
        let (code, err) = resume_code(r#"{"running":true,"paused":false}"#);
        assert_eq!(code, 0);
        assert_eq!(err, "");
    }

    #[test]
    fn resumed_but_stay_paused_not_cleared_warns() {
        let (code, err) = resume_code(r#"{"running":true,"paused":false,"stayPaused":true}"#);
        assert_eq!(code, 0);
        assert!(err.contains("comes up paused again after a restart"));
    }

    #[test]
    fn resume_failed_exits_one_with_the_engine_error() {
        let (code, err) = resume_code(r#"{"running":false,"engineError":"Close wireguard.exe."}"#);
        assert_eq!(code, 1);
        assert_eq!(err, "Error: the engine didn't start. Close wireguard.exe.\n");
        let (code, err) = resume_code(r#"{"running":false}"#);
        assert_eq!(code, 1);
        assert_eq!(err, "Error: the engine didn't start.\n");
    }

    #[test]
    fn answer_that_is_not_a_status_exits_one() {
        for body in ["not json", "[1,2]"] {
            let (code, err) = pause_code(body, false);
            assert_eq!(code, 1);
            assert_eq!(err, "Error: the service's answer wasn't a status.\n");
            let (code, err) = resume_code(body);
            assert_eq!(code, 1);
            assert_eq!(err, "Error: the service's answer wasn't a status.\n");
        }
    }

    #[test]
    fn api_key_set_and_clear_go_over_the_pipe_only() {
        let backend = MockBackend::ok("{}").with_pipe(|cmd| {
            assert_eq!(cmd, "CLEAR_API_KEY");
            Ok((true, r#"{"ok":true,"message":"Removed the saved API key."}"#.to_string()))
        });
        let r = run_with(&["api-key", "clear"], backend, None, DEFAULT_BASE_URL, "");
        assert_eq!(r.code, 0);
        assert_eq!(r.out, "Removed the saved API key.\n");
        assert_eq!(r.backend.http_count(), 0);

        let key = "new-key-0123456789abcdef";
        let backend = MockBackend::ok("{}").with_pipe(move |cmd| {
            assert_eq!(cmd, format!("SET_API_KEY {{\"key\":\"{key}\"}}"));
            Ok((true, r#"{"ok":true,"message":"Saved the API key."}"#.to_string()))
        });
        let r = run_with(&["api-key", "set"], backend, None, DEFAULT_BASE_URL, &format!("  {key}\r\n"));
        assert_eq!(r.code, 0);
        assert_eq!(r.out, "Saved the API key.\n");
        assert_eq!(r.backend.http_count(), 0);
    }

    #[test]
    fn api_key_generate_prints_key_on_stdout_and_notes_on_stderr() {
        let backend = MockBackend::ok("{}").with_pipe(|cmd| {
            assert!(cmd.starts_with("SET_API_KEY {\"key\":\""));
            Ok((true, r#"{"message":"Saved the API key."}"#.to_string()))
        });
        let r = run_with(&["api-key", "set", "--generate"], backend, None, DEFAULT_BASE_URL, "");
        assert_eq!(r.code, 0);
        assert_eq!(r.out.trim().len(), 64);
        assert!(r.err.contains("shown this once"));
        assert!(r.err.contains("Saved the API key."));
        assert_eq!(r.backend.http_count(), 0);
    }

    #[test]
    fn api_key_unreachable_reports_error_and_exit_one() {
        let r = run_with(&["api-key", "clear"], MockBackend::ok("{}"), None, DEFAULT_BASE_URL, "");
        assert_eq!(r.code, 1);
        assert!(r.err.starts_with("Error: couldn't reach the OpenNetLimit service on this PC."));
    }

    #[test]
    fn selftest_rejects_bad_limit_before_touching_the_service() {
        for value in ["0", "-5", "abc", "1.5"] {
            let r = run(&["selftest", "--limit", value], MockBackend::ok("{}"));
            assert_eq!(r.code, 1, "{value}");
            assert_eq!(
                r.err,
                format!("Error: --limit value '{value}' is not a positive number\n")
            );
            assert_eq!(r.backend.http_count(), 0);
        }
        // A valid limit with the service down fails through the self test's own message path.
        let backend = MockBackend::http_down("No connection could be made");
        let r = run_with(&["selftest", "--limit", "300"], backend, Some("k"), DEFAULT_BASE_URL, "");
        assert_eq!(r.code, 1);
        assert!(r.err.starts_with("Error: The OpenNetLimit service isn't answering (No connection could be made). Is it running?"), "{}", r.err);
        // Drop the result file written by the failing test so it doesn't linger for diagnose.
        let _ = std::fs::remove_file(diagnose::last_self_test_path());
    }

    #[test]
    fn selftest_engine_down_reports_fail_and_exit_one() {
        let backend = MockBackend::ok(r#"{"running":false,"engineError":"WinDivert couldn't open (error 5)."}"#);
        let r = run_with(&["selftest", "--limit", "300"], backend, Some("k"), DEFAULT_BASE_URL, "");
        assert_eq!(r.code, 1);
        assert!(r.out.contains("The packet engine isn't running. WinDivert couldn't open (error 5)."), "{}", r.out);
        assert!(r.out.contains("FAIL: The packet engine isn't running."));
        let _ = std::fs::remove_file(diagnose::last_self_test_path());
    }

    #[test]
    fn diagnose_writes_bundle_and_prints_summary() {
        let tmp = std::env::temp_dir().join(format!("onl-cli-diag-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let zip_path = tmp.join("out.zip");
        let backend = MockBackend::status(403, r#"{"error":"api key not configured"}"#).with_pipe(
            |cmd| match cmd {
                "STATUS" => Ok((true, r#"{"running":true,"activeRules":2}"#.to_string())),
                "PC_LIMIT" => Ok((true, r#"{"downloadBytesPerSecond":0,"uploadBytesPerSecond":0}"#.to_string())),
                _ => Ok((false, r#"{"error":"stats unavailable"}"#.to_string())),
            },
        );
        let r = run_with(
            &["diagnose", "-o", zip_path.to_str().unwrap()],
            backend,
            Some("k"),
            DEFAULT_BASE_URL,
            "",
        );
        // With an API key set no pipe fallback happens, and with REST refusing the reads every
        // fetched part becomes a warning, but the bundle is still written.
        assert_eq!(r.code, 0, "{}", r.err);
        assert!(r.out.starts_with(&format!("Diagnostics bundle written to: {}", zip_path.display())), "{}", r.out);
        assert!(r.out.contains("(API keys, secrets, email addresses, user profile names and remote IPs redacted)."));
        assert!(r.out.contains("App names/paths and rules were omitted (pass --include-apps to include them)."));
        assert!(r.err.contains("Note: Could not fetch /api/v1/status"), "{}", r.err);
        let bytes = std::fs::read(&zip_path).unwrap();
        let entries = zip::read_stored_zip(&bytes).unwrap();
        assert!(entries.iter().any(|(n, _)| n == "manifest.json"));
        assert!(entries.iter().any(|(n, _)| n == "environment.txt"));
        assert!(!entries.iter().any(|(n, _)| n == "service-status.json"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn diagnose_fetch_uses_pipe_when_rest_is_down_without_key() {
        let tmp = std::env::temp_dir().join(format!("onl-cli-diag-pipe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let zip_path = tmp.join("out.zip");
        let backend = MockBackend::http_down("refused").with_pipe(|cmd| match cmd {
            "STATUS" => Ok((true, r#"{"running":true,"activeRules":2}"#.to_string())),
            "PC_LIMIT" => Ok((true, r#"{"downloadBytesPerSecond":0,"uploadBytesPerSecond":0}"#.to_string())),
            _ => Ok((false, r#"{"error":"stats unavailable"}"#.to_string())),
        });
        let r = run_with(
            &["diagnose", "--output", zip_path.to_str().unwrap(), "--include-apps"],
            backend,
            None,
            DEFAULT_BASE_URL,
            "",
        );
        assert_eq!(r.code, 0, "{}", r.err);
        assert!(r.out.contains("App names/rules were included (--include-apps)."), "{}", r.out);
        assert!(r.err.contains("Note: Could not fetch /api/v1/rules: {\"error\":\"stats unavailable\"}"), "{}", r.err);
        assert_eq!(
            *r.backend.pipe_calls.borrow(),
            vec![
                "STATUS".to_string(),
                "PC_LIMIT".to_string(),
                "RULES".to_string(),
                "SNAPSHOT".to_string(),
                "QUOTAS".to_string(),
            ]
        );
        let entries = zip::read_stored_zip(&std::fs::read(&zip_path).unwrap()).unwrap();
        let status = entries.iter().find(|(n, _)| n == "service-status.json").unwrap();
        assert!(String::from_utf8_lossy(&status.1).contains("\"activeRules\": 2"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn diagnose_output_path_errors_are_reported_with_exit_one() {
        // A directory as output path can't be created as a file.
        let tmp = std::env::temp_dir().join(format!("onl-cli-diag-err-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let r = run_with(
            &["diagnose", "--output", tmp.to_str().unwrap()],
            MockBackend::http_down("refused"),
            Some("k"),
            DEFAULT_BASE_URL,
            "",
        );
        assert_eq!(r.code, 1);
        assert!(r.err.starts_with("Error: "), "{}", r.err);
        assert_eq!(r.out, "");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn mcp_command_proxies_stdin_messages_to_the_service_mcp_endpoint() {
        let reply = r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"opennetlimit","version":"1.3.1"}}}"#;
        let input = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{}}}\n";
        let r = run_with(
            &["mcp"],
            MockBackend::ok(reply),
            None,
            DEFAULT_BASE_URL,
            input,
        );
        assert_eq!(r.code, 0, "{}", r.err);
        assert_eq!(r.out, format!("{reply}\n"));
        assert_eq!(r.err, "");
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, HttpMethod::Post);
        assert_eq!(calls[0].1, format!("{DEFAULT_BASE_URL}/mcp"));
        assert_eq!(calls[0].3.as_deref(), Some(input.trim_end()));
    }

    #[test]
    fn mcp_appears_in_usage() {
        assert!(USAGE.contains("  mcp "));
        assert!(USAGE.contains("Model Context Protocol"));
    }
}
