//! The `onl` command dispatcher, ported from `Program.cs`, with injectable backend and console
//! so every command can be tested without a running service.

use crate::api_key::{self, Terminal};
use crate::commands::{
    add_rule_body, apply_auto_pause_args, ask_answer_body, ask_metered_body, change_metered_names,
    history_body, history_change, history_keep_change, history_removal_note, metered_names_body,
    parse_close_connections, parse_duration_seconds, parse_metered_names, parse_open_connections,
    pc_limit_body, profile_pc_limit, profile_triggers_body, stats_path, tcp_connections_to_close,
    AutoPauseConfig,
};
use crate::commands;
use crate::console;
use crate::data;
use crate::diagnose::{self, DiagnoseSources};
use crate::explain;
use crate::missing;
use crate::roundtrip;
use crate::update;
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

pub const USAGE: &str = r#"OpenNetLimit-RS CLI: scriptable bandwidth rule management

Usage: onl <command> [options]

Commands:
  status                          Service status and diagnostics
  snapshot                        Current per-process traffic snapshot
  processes                       Tracked processes
  health                          Liveness check
  selftest [--limit <speed>]      Limit this client, measure loopback traffic,
                                  then remove the limit (default 256 KB/s)
  diagnose [--output <file.zip>]  Create a redacted diagnostics zip for bug reports
    [--include-apps]              (API keys and remote IPs are redacted; pass
                                  --include-apps to include app names and rules)
  pause [--stay-paused] [--for <span>] Stop limiting and unload the driver, for games
                                  whose anti-cheat won't start beside it. Exits 2
                                  if the driver is still loaded, and says why.
                                  --stay-paused keeps it paused after a restart
  resume                          Start limiting again
  auto-pause [on|off|add|remove|set|clear]
                                  Manage the anti-cheat auto-pause process watchlist
  metered                         List the networks you set as metered
  metered add [<name>]            Treat a network as metered whatever Windows says,
  metered remove [<name>]         or stop. Without a name it's the connected one

  profile list                    List rule profiles and the active profile
  profile add <name>              Create a named rule profile
  profile use <name>              Switch the active rule profile immediately
  profile when <name>             Switch to it while a program runs or on a network
    [--program <name>]              Program to switch on. Give it again for more
    [--network <name>]              Network to switch on. Give it again for more
    [--clear]                       Empty the lists you don't give
  profile pc-limit <name>         Give it a whole-PC limit of its own, used instead
    [--download <speed>]            of the one from `pc-limit set` while it's
    [--upload <speed>]              active. 0 both ways is no limit
    [--include-lan]                 Count the local network too
    [--clear]                       Go back to the one from `pc-limit set`
  profile automatic               Let programs and networks switch the profile
                                  again after you picked one
  profile delete <name>           Delete a named rule profile (except Default)

  pc-limit                        Show the whole-PC limit
  pc-limit set                    Cap the whole PC's internet traffic, shared
    [--download <speed>]            by every app. A direction left out has no
    [--upload <speed>]              cap. Apps with their own limit stay under it
    [--include-lan]                 Count the local network too
    [--follow-line]                 Lower the cap while the line is slower than
                                  it. While it's on, the service pings the
                                  configured quality target (automatic: 8.8.8.8
                                  or 9.9.9.9; change it with `onl quality set`)
  pc-limit off                   Turn the whole-PC limit off
  pc-limit suggest                Show the highest speeds seen and 90% of them, a
                                  good place to start a limit
  pc-limit check                  Measure the round trip to the configured quality
                                  target with the line quiet, then during a
                                  download you start

  history                         Show how long traffic history is kept
  history set                     Change it. A time left out stays as it is
    [--hourly <days>]               Hour by hour, 30 to 365 days
    [--daily <days>|keep]           Daily totals, 90 days or more, or for good

  quality                         Show connection quality settings, live latency
                                  and recent speed tests
  quality set                     Change them (Administrator terminal)
    [--ping on|off]                 Track latency (off by default)
    [--target <ip>|auto]            One IPv4 or IPv6 address, or auto (8.8.8.8
                                    then 9.9.9.9). Used by follow-line and checks
    [--speedtest off|6h|daily]      Scheduled speed tests (skip metered networks)
    [--speedtest-url <url>|default] http(s) base URL instead of Cloudflare
  speedtest [--json]              Run a speed test now (about 25 MB download and
                                  10 MB upload) and print the result

  rules list                      List all bandwidth rules
  rules add --process <name>      Add a bandwidth rule
    | --service <name>              or one on a Windows service (DoSvc, BITS)
    [--download <speed>]            Download limit: KB/s, or say the unit, like
    [--upload <speed>]              20Mbps or 2.5MB/s. Upload limit the same way
    [--each-process]                Give each process the whole limit. Without it
                                    all processes of the program share one,
                                    except under dotnet, java, node, python,
                                    powershell and msedgewebview2, which run
                                    other apps
    [--each-connection]             Give each connection the whole limit instead
                                    of sharing it across the rule's connections
    [--include-children]            Cover the programs it starts too, like the
                                    helpers a launcher downloads with
    [--action Limit|Block|Allow]     Rule action (default: Limit)
    [--priority Low|Normal|High]    Its share of the whole-PC limit beside
                                    other apps (High gets 4x Normal, Normal
                                    4x Low). Allow with a priority limits nothing
    [--skip-pc-limit]               Leave it out of the whole-PC limit. It still
                                    counts toward data caps
    [--group <name>]                Assign to a rule group
    [--profile <name>]              Apply only when this rule profile is active
    [--name <label>]                Human-readable rule name
    [--note <text>]                 Why the rule is there, for you to read later
    [--scope All|Internet|Local]    Only internet traffic, or only the local network
    [--protocol Tcp|Udp]            Protocol filter
    [--ip <addr or CIDR>]           Remote IP/subnet filter
    [--port <ports>]                Remote port filter: 443, 27015-27050, or a
                                    list in quotes, "80,443,8000-8100"
    [--domain <pattern>]            DNS domain filter (e.g. *.example.com)
    [--country <codes>]             Comma-separated 2-letter country codes (e.g. US,DE)
    [--publisher <name>]            Require verified Authenticode publisher name
    [--duration <span>]             Temporary expiry from now (e.g. 15m, 1h, 4h, 2d)
    [--hours <from-to>]             Apply only in these hours, like 08:00-12:00.
                                    Repeat for more hours on the same days
    [--days <names>]                Apply only on these days, like Mon,Tue,Wed
    [--metered-only]                Apply only while the connection is metered
    [--network <name>]              Apply only on this network, by the name
                                    Windows shows. Repeat for more networks
  rules explain --process <name>  Say which rule decides for a program, and why
                                  each other one doesn't apply. Takes a full
                                  path too, for one copy of the program
  rules remove <id>               Remove a rule by ID
  rules missing                   List the rules whose program isn't on this PC
                                  any more
  rules remove --missing          Remove all of those
  rules export                    Export rules as JSON
  rules import <file> [--replace] Import rules from a JSON file, or piped in

  backup [<file>]                 Save the whole setup to one file: rules, alerts,
                                  profiles, limits, auto-pause, Ask mode and
                                  metered networks. No keys, webhook addresses or
                                  history. Without a file it's printed
  restore <file> [--preview]      Put a backup in place of what's here, on this PC
                                  or another one. It's all checked first, and one
                                  bad part stops it before anything changes.
                                  --preview only says what it would replace

  stats top [--days N] [--limit N] Top processes by bandwidth
  stats hourly [--process <name>] [--hours N] [--csv]  Hourly stats
  stats daily [--process <name>] [--days N] [--csv]    Daily stats

  groups list                     List rule group names
  groups <name>                   Show rules in a group

  quotas                          Quota states
  connections                     Recent connection log (this service run)
  connections history             Persisted connection decisions, newest first
    [--days N] [--limit N]          Defaults: 7 days, 500 events
    [--process <name>] [--host <text>] [--action <text>]
  connections open [--pid <id>]   Open connections, of one process or all
  connections close --pid <id> [--local-port <port>]
                                  Close a process's TCP connections, or only
                                  the ones on one local port
  hosts [--days N] [--limit N]    Hosts by bytes moved and their apps, from the
                                  persisted flow history (default 30 days, 50)
  ip-names                        List named IP addresses
  ip-names set <ip> <name...>     Give an IPv4 or IPv6 address a friendly name
  ip-names remove <ip>            Remove the name for an IP address
  urls [--days N] [--limit N]     Advanced mode URL log (off by default): TLS/SNI host
    [--direction in|out]            names and plaintext HTTP URLs, both directions
    [--process <name>] [--search <text>]
  urls on | urls off              Turn advanced URL logging on or off (Administrator)
  urls clear                      Remove saved URL log entries (Administrator)

  ask                             Ask mode: on or off, and what's waiting
  ask on | ask off                Hold programs no rule names off the network
                                  until they're answered
  ask metered on | off            Also do that by itself on a metered connection
  ask answer <id> allow|once|block|limit [--download <speed>] [--upload <speed>]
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
                                  prompt. Replaces all saved keys. Needs an
                                  Administrator terminal
  api-key set --generate          Make a random key, save it and print it once
  api-key create [--name NAME]    Add another named API key (--generate prints a new
                                  random key once) so each client can have its own
  api-key list                    Show saved API keys: names, ids, creation and
                                  last-used times
  ports [PORT]                    Show which process owns each TCP/UDP socket, or
                                  only those using PORT (1-65535)
  api-key revoke NAME|ID          Revoke one named API key; it stops working at once
  api-key clear                   Remove all saved API keys
  virustotal-key set              Save your VirusTotal key the same way, for looking
                                  programs up by their hash
  virustotal-key clear            Remove the saved VirusTotal key

A change that's in force but couldn't be saved exits 2 and says why. A restart loses it.

  data remove                     Stop the service and delete your rules, history,
                                  settings and saved API key. Nothing asks first.
                                  Needs an Administrator terminal. Exits 2 if an
                                  API key may be left, since only a running
                                  service can remove that

  update                          Say whether there's a newer version on GitHub
  update install                  Download its setup from this project's releases,
                                  check it against GitHub's own SHA-256 and start
                                  it. Windows asks for administrator rights

Environment:
  OPENNETLIMIT_API_URL            REST API base URL (default: http://127.0.0.1:47719)
  OPENNETLIMIT_API_KEY            API key for mutations and remote access (optional
                                  when running elevated locally: falls back to the
                                  local Named Pipe automatically). On this PC it's
                                  only sent to the service, never to another
                                  program on its port
  OPENNETLIMIT_API_TUNNEL=1       The address is a tunnel to another PC, so send the
                                  key to the program that holds the port here
  OPENNETLIMIT_NO_UPDATE_CHECK=1  Turns update off, in the app too"#;

pub const DEFAULT_BASE_URL: &str = "http://127.0.0.1:47719";

/// The transport a command uses: a REST sender plus the local pipe sender.
pub trait Backend {
    fn http(&self) -> &dyn HttpSender;
    fn send_pipe(
        &self,
        command: &str,
        reply_timeout: Option<Duration>,
    ) -> Result<(bool, String), PipeError>;

    /// What `sc query` prints for every service that's running, for `onl status`'s traffic shaper note.
    fn running_services(&self) -> Result<String, String> {
        Ok(String::new())
    }

    /// The accounts on this PC, so `onl diagnose` can take their names out of the bundle.
    fn accounts(&self) -> Result<Vec<diagnose::LocalAccount>, String> {
        Ok(Vec::new())
    }

    /// Code Integrity log entries about any WinDivert64.sys, for `onl diagnose`.
    fn driver_block_events(&self) -> Result<Vec<diagnose::DriverBlockEvent>, String> {
        Ok(Vec::new())
    }

    /// `sc query` for a service, for `onl diagnose`.
    fn diagnose_query_service(&self, name: &str) -> Result<String, String> {
        diagnose::RealSources.query_service(name)
    }

    /// `sc qc` for a service, for `onl diagnose`.
    fn diagnose_query_service_config(&self, name: &str) -> Result<String, String> {
        diagnose::RealSources.query_service_config(name)
    }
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

    fn running_services(&self) -> Result<String, String> {
        diagnose::RealSources.running_services()
    }

    fn accounts(&self) -> Result<Vec<diagnose::LocalAccount>, String> {
        diagnose::RealSources.accounts()
    }

    fn driver_block_events(&self) -> Result<Vec<diagnose::DriverBlockEvent>, String> {
        diagnose::RealSources.driver_block_events()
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

    fn error(&mut self, message: &str) {
        let _ = writeln!(self.console.stderr, "{message}");
    }

    fn no_such_command(&mut self, typed: &str) -> i32 {
        let _ = writeln!(
            self.console.stderr,
            "Error: there's no '{typed}' command. Run `onl help` for the ones there are."
        );
        1
    }

    /// Runs one invocation and turns errors into the same stderr output and exit codes as
    /// `Program.Main`'s catch blocks.
    pub fn run(&mut self, args: &[String]) -> i32 {
        if args.is_empty() {
            return self.print_usage();
        }
        // A command that takes nothing after it rejects anything more: `onl pc-limit off --download`
        // would otherwise turn off the upload limit too.
        if let Some(words) = words_of_plain_command(args) {
            let rest = &args[words..];
            if let Err(message) = commands::parse_options(rest, &[], &[], &[], 0) {
                let _ = writeln!(self.console.stderr, "{message}");
                return 1;
            }
        }
        let result = match args[0].to_ascii_lowercase().as_str() {
            "status" => self.show_status(),
            "snapshot" => self.get_json("/api/v1/snapshot"),
            "processes" => self.get_json("/api/v1/processes"),
            "rules" => self.handle_rules(&args[1..]),
            "stats" => self.handle_stats(&args[1..]),
            "groups" => self.handle_groups(&args[1..]),
            "quotas" => self.get_json("/api/v1/quotas"),
            "connections" => self.handle_connections(&args[1..]),
            "hosts" | "host" => self.show_hosts(&args[1..]),
            "ip-names" | "ip-name" => self.handle_ip_names(&args[1..]),
            "urls" | "url-log" => self.handle_url_log(&args[1..]),
            "ports" | "port" => self.show_ports(&args[1..]),
            "ask" => self.handle_ask(&args[1..]),
            "alerts" => self.get_json("/api/v1/alerts/events"),
            "health" => self.get_json("/health"),
            "selftest" => self.run_self_test(&args[1..]),
            "diagnose" => self.run_diagnose(&args[1..]),
            "pause" => self.pause_engine(&args[1..]),
            "resume" => self.resume_engine(),
            "auto-pause" => self.handle_auto_pause(&args[1..]),
            "metered" => self.handle_metered(&args[1..]),
            "backup" => self.back_up(&args[1..]),
            "restore" => self.restore(&args[1..]),
            "profile" | "profiles" => self.handle_profiles(&args[1..]),
            "pc-limit" => self.handle_pc_limit(&args[1..]),
            "history" => self.handle_history(&args[1..]),
            "quality" => self.handle_quality(&args[1..]),
            "speedtest" => self.run_speed_test(&args[1..]),
            "data" => self.run_data(&args[1..]),
            "api-key" => self.run_api_key(&args[1..]),
            "virustotal-key" => self.run_virustotal_key(&args[1..]),
            "update" => return self.run_update(&args[1..]),
            "mcp" => return self.run_mcp(),
            "help" | "--help" | "-h" => return self.print_help(),
            _ => {
                return self.no_such_command(&args[0]);
            }
        };
        match result {
            Ok(code) => code,
            Err(CliError::Http(err)) => {
                let _ = writeln!(self.console.stderr, "Error: {}", err.message);
                let _ = writeln!(self.console.stderr, "Is the OpenNetLimit-RS service running?");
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

    /// Prints the usage and exits 1 (no command).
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
        let console = &mut *self.console;
        Ok(change_outcome(succeeded, &response, &mut *console.stderr))
    }

    fn put_json(&mut self, path: &str, body: String) -> CliResult {
        let (succeeded, response) =
            self.send_with_pipe_fallback(HttpMethod::Put, path, Some(&body))?;
        self.print_formatted(&response);
        let console = &mut *self.console;
        Ok(change_outcome(succeeded, &response, &mut *console.stderr))
    }

    fn delete_json(&mut self, path: &str) -> CliResult {
        let (succeeded, body) = self.send_with_pipe_fallback(HttpMethod::Delete, path, None)?;
        self.print_formatted(&body);
        let console = &mut *self.console;
        Ok(change_outcome(succeeded, &body, &mut *console.stderr))
    }

    fn post_empty(&mut self, path: &str) -> Result<(bool, String), CliError> {
        self.send_with_pipe_fallback(HttpMethod::Post, path, Some(""))
    }

    // ---- status ----

    fn show_status(&mut self) -> CliResult {
        let (succeeded, body) = self.send_with_pipe_fallback(HttpMethod::Get, "/api/v1/status", None)?;
        self.print_formatted(&body);
        if !succeeded {
            return Ok(1);
        }
        {
            let mut err = &mut *self.console.stderr;
            note_planned_driver_block(&body, &mut err);
            note_metered_by_user(&body, &mut err);
        }
        // The services looked through are this PC's, so a status read from another PC gets no such note.
        if is_this_pc(&self.base_url) {
            match self.backend.running_services() {
                Ok(running) => {
                    let mut err = &mut *self.console.stderr;
                    note_traffic_shapers(&running, &mut err);
                }
                Err(message) => {
                    let _ = writeln!(
                        self.console.stderr,
                        "Note: couldn't check for other programs that slow apps down: {message}"
                    );
                }
            }
        }
        Ok(0)
    }

    // ---- rules ----

    fn handle_rules(&mut self, args: &[String]) -> CliResult {
        if args.is_empty() {
            return self.get_json("/api/v1/rules");
        }
        match args[0].to_ascii_lowercase().as_str() {
            "add" => self.add_rule(&args[1..]),
            "remove" | "delete" => self.remove_rule(&args[1..]),
            "list" | "export" => self.get_json("/api/v1/rules"),
            "missing" => self.run_missing_rules(false),
            "import" => self.import_rules(&args[1..]),
            "explain" => self.explain_rules(&args[1..]),
            _ => Ok(self.no_such_command(&format!("rules {}", args[0]))),
        }
    }

    fn add_rule(&mut self, args: &[String]) -> CliResult {
        match add_rule_body(args) {
            Ok(body) => self.post_json("/api/v1/rules", body.pretty()),
            Err(message) => {
                self.error(&message);
                Ok(1)
            }
        }
    }

    fn remove_rule(&mut self, args: &[String]) -> CliResult {
        let options = match commands::parse_options(args, &[], &[], &["--missing"], 1) {
            Ok(options) => options,
            Err(message) => {
                self.error(&message);
                return Ok(1);
            }
        };
        let id = options.arguments.first().cloned();
        if options.has("--missing") == id.is_some() {
            let message = if id.is_none() {
                "Error: give a rule ID, or --missing for every rule whose program is gone"
            } else {
                "Error: give a rule ID or --missing, not both"
            };
            self.error(message);
            return Ok(1);
        }
        match id {
            None => self.run_missing_rules(true),
            Some(id) => self.delete_json(&format!(
                "/api/v1/rules/{}",
                transport::escape_data_string(&id)
            )),
        }
    }

    fn run_missing_rules(&mut self, remove: bool) -> CliResult {
        if !is_this_pc(&self.base_url) {
            self.error("Error: this looks for programs on this PC, so OPENNETLIMIT_API_URL has to point at the service here, like http://127.0.0.1:47719. For another PC's rules, run it there.");
            return Ok(1);
        }
        let (succeeded, body) = self.send_with_pipe_fallback(HttpMethod::Get, "/api/v1/rules", None)?;
        if !succeeded {
            self.error(&body);
            return Ok(1);
        }
        let missing = match missing::find_missing(&body, &missing::is_gone) {
            Ok(list) => list,
            Err(message) => {
                self.error(&message);
                return Ok(1);
            }
        };
        if !remove {
            let array = serde_json::Value::Array(missing);
            let compact = serde_json::to_string(&array).unwrap_or_else(|_| "[]".to_string());
            self.print_formatted(&compact);
            return Ok(0);
        }
        if missing.is_empty() {
            let _ = writeln!(self.console.stdout, "No rule's program is missing.");
            return Ok(0);
        }
        for rule in missing {
            let path = missing::rule_process_path(&rule);
            let Some(id) = missing::rule_id(&rule) else {
                continue;
            };
            let (succeeded, answer) = self.send_with_pipe_fallback(
                HttpMethod::Delete,
                &format!("/api/v1/rules/{}", transport::escape_data_string(&id)),
                None,
            )?;
            if !succeeded {
                let line = format!("Error: couldn't remove the rule on {path}: {answer}");
                self.error(&line);
                return Ok(1);
            }
            let _ = writeln!(self.console.stdout, "Removed the rule on {path}");
        }
        Ok(0)
    }

    fn explain_rules(&mut self, args: &[String]) -> CliResult {
        let options = match commands::parse_options(args, &["--process"], &[], &[], 0) {
            Ok(options) => options,
            Err(message) => {
                self.error(&message);
                return Ok(1);
            }
        };
        let Some(program) = options.value("--process") else {
            self.error("Error: say which program: onl rules explain --process <name>");
            return Ok(1);
        };
        let path = format!(
            "/api/v1/rules/explain?process={}",
            transport::escape_data_string(program)
        );
        let (succeeded, body) = self.send_with_pipe_fallback(HttpMethod::Get, &path, None)?;
        if !succeeded {
            self.print_formatted(&body);
            return Ok(1);
        }
        let _ = write!(self.console.stdout, "{}", explain::of_reply(&body));
        Ok(0)
    }

    fn import_rules(&mut self, args: &[String]) -> CliResult {
        let options = match commands::parse_options(args, &[], &[], &["--replace"], 1) {
            Ok(options) => options,
            Err(message) => {
                self.error(&message);
                return Ok(1);
            }
        };
        let Some(json) = self.read_import(options.arguments.first().map(String::as_str))? else {
            return Ok(1);
        };
        let replace = if options.has("--replace") { "True" } else { "False" };
        self.post_json(&format!("/api/v1/rules/import?replace={replace}"), json)
    }

    /// The JSON to import or restore, from `file`, or from what's piped in when there's no file or
    /// it's "-". `Ok(None)` means the reason was already printed on stderr.
    fn read_import(&mut self, file: Option<&str>) -> Result<Option<String>, CliError> {
        const MAX_IMPORT_BYTES: usize = 1024 * 1024; // 1 MB limit matching REST API
        let json: String;
        if let Some(path) = file.filter(|p| *p != "-") {
            if !Path::new(path).exists() {
                let message = format!("Error: there's no file '{path}'");
                self.error(&message);
                return Ok(None);
            }
            let meta = std::fs::metadata(path).map_err(|e| CliError::Io(e.to_string()))?;
            if meta.len() > MAX_IMPORT_BYTES as u64 {
                let message = format!(
                    "Error: import file exceeds {}KB limit",
                    MAX_IMPORT_BYTES / 1024
                );
                self.error(&message);
                return Ok(None);
            }
            let bytes = std::fs::read(path).map_err(|e| CliError::Io(e.to_string()))?;
            json = decode_text_file(&bytes);
        } else {
            if !self.console.stdin_redirected {
                self.error("Error: give a file, or pipe its text in.");
                return Ok(None);
            }
            let mut raw = Vec::new();
            self.console
                .stdin
                .read_to_end(&mut raw)
                .map_err(|e| CliError::Io(e.to_string()))?;
            let text = strip_bom(&String::from_utf8_lossy(&raw)).to_string();
            if text.chars().count() > MAX_IMPORT_BYTES {
                let message = format!(
                    "Error: stdin input exceeds {}KB limit",
                    MAX_IMPORT_BYTES / 1024
                );
                self.error(&message);
                return Ok(None);
            }
            json = text;
        }
        Ok(Some(json))
    }

    // ---- stats ----

    fn handle_stats(&mut self, args: &[String]) -> CliResult {
        let path = match stats_path(args) {
            Ok(path) => path,
            Err(message) => {
                self.error(&message);
                return Ok(1);
            }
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
        if let Err(message) = commands::parse_options(args, &[], &[], &[], 1) {
            self.error(&message);
            return Ok(1);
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
        if args[0].eq_ignore_ascii_case("history") {
            let options = match commands::parse_options(
                &args[1..],
                &["--days", "--limit", "--process", "--host", "--action"],
                &[],
                &[],
                0,
            ) {
                Ok(options) => options,
                Err(message) => {
                    self.error(&message);
                    return Ok(1);
                }
            };
            let mut params: Vec<(&str, String)> = Vec::new();
            for (option, key) in [("--days", "days"), ("--limit", "limit")] {
                if let Some(value) = options.value(option) {
                    match value.trim().parse::<u32>() {
                        Ok(number) if number > 0 => params.push((key, number.to_string())),
                        _ => {
                            let line = format!(
                                "Error: {option} value '{value}' is not a whole number above 0"
                            );
                            self.error(&line);
                            return Ok(1);
                        }
                    }
                }
            }
            for (option, key) in [("--process", "process"), ("--host", "host"), ("--action", "action")] {
                if let Some(value) = options.value(option).filter(|v| !v.trim().is_empty()) {
                    params.push((key, transport::escape_data_string(value.trim())));
                }
            }
            let path = with_query("/api/v1/connections/history", &params);
            return self.get_json(&path);
        }
        if args[0].eq_ignore_ascii_case("close") {
            return self.close_connections(&args[1..]);
        }
        if !args[0].eq_ignore_ascii_case("open") {
            return Ok(self.no_such_command(&format!("connections {}", args[0])));
        }
        let options = match commands::parse_options(&args[1..], &["--pid"], &[], &[], 0) {
            Ok(options) => options,
            Err(message) => {
                self.error(&message);
                return Ok(1);
            }
        };
        let Some(pid) = options.value("--pid") else {
            return self.get_json("/api/v1/connections/open");
        };
        let parsed = if !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()) {
            pid.parse::<u32>().ok()
        } else {
            None
        };
        let Some(process_id) = parsed else {
            let line = format!("Error: --pid value '{pid}' is not a process ID");
            self.error(&line);
            return Ok(1);
        };
        self.get_json(&format!("/api/v1/connections/open?pid={process_id}"))
    }

    fn show_hosts(&mut self, args: &[String]) -> CliResult {
        let options = match commands::parse_options(&args[..], &["--days", "--limit"], &[], &[], 0) {
            Ok(options) => options,
            Err(message) => {
                self.error(&message);
                return Ok(1);
            }
        };
        let mut params: Vec<(&str, String)> = Vec::new();
        for (option, key) in [("--days", "days"), ("--limit", "limit")] {
            if let Some(value) = options.value(option) {
                match value.trim().parse::<u32>() {
                    Ok(number) if number > 0 => params.push((key, number.to_string())),
                    _ => {
                        let line = format!(
                            "Error: {option} value '{value}' is not a whole number above 0"
                        );
                        self.error(&line);
                        return Ok(1);
                    }
                }
            }
        }
        let path = with_query("/api/v1/hosts", &params);
        self.get_json(&path)
    }

    fn handle_ip_names(&mut self, args: &[String]) -> CliResult {
        if args.is_empty() || args[0].eq_ignore_ascii_case("list") {
            let len = args.len();
            if len > 1 {
                self.error("Usage: onl ip-names [list]");
                return Ok(1);
            }
            return self.get_json("/api/v1/ip-names");
        }
        match args[0].to_ascii_lowercase().as_str() {
            "set" => {
                if args.len() < 3 {
                    self.error("Usage: onl ip-names set <ip> <name...>");
                    return Ok(1);
                }
                let ip = match onl_core::models::normalize_ip_name_ip(&args[1]) {
                    Ok(ip) => ip,
                    Err(message) => {
                        self.error(&format!("Error: {message}"));
                        return Ok(1);
                    }
                };
                let name = match onl_core::models::normalize_ip_name_label(&args[2..].join(" ")) {
                    Ok(name) => name,
                    Err(message) => {
                        self.error(&format!("Error: {message}"));
                        return Ok(1);
                    }
                };
                let body = serde_json::json!({ "ip": ip, "name": name }).to_string();
                self.put_json("/api/v1/ip-names", body)
            }
            "remove" | "delete" => {
                if args.len() != 2 {
                    self.error("Usage: onl ip-names remove <ip>");
                    return Ok(1);
                }
                let ip = match onl_core::models::normalize_ip_name_ip(&args[1]) {
                    Ok(ip) => ip,
                    Err(message) => {
                        self.error(&format!("Error: {message}"));
                        return Ok(1);
                    }
                };
                let body = serde_json::json!({ "ip": ip, "name": "" }).to_string();
                self.put_json("/api/v1/ip-names", body)
            }
            _ => Ok(self.no_such_command(&format!("ip-names {}", args[0]))),
        }
    }

    fn handle_url_log(&mut self, args: &[String]) -> CliResult {
        if let Some(first) = args.first() {
            if first.eq_ignore_ascii_case("on") || first.eq_ignore_ascii_case("off") {
                if let Err(message) = commands::parse_options(&args[1..], &[], &[], &[], 0) {
                    self.error(&message);
                    return Ok(1);
                }
                let enabled = first.eq_ignore_ascii_case("on");
                let body = serde_json::json!({ "urlLogging": enabled }).to_string();
                return self.put_json("/api/v1/url-log", body);
            }
            if first.eq_ignore_ascii_case("clear") {
                if let Err(message) = commands::parse_options(&args[1..], &[], &[], &[], 0) {
                    self.error(&message);
                    return Ok(1);
                }
                return self.delete_json("/api/v1/url-log");
            }
        }
        let options = match commands::parse_options(
            args,
            &["--days", "--limit", "--direction", "--process", "--search"],
            &[],
            &[],
            0,
        ) {
            Ok(options) => options,
            Err(message) => {
                self.error(&message);
                return Ok(1);
            }
        };
        let mut params: Vec<(&str, String)> = Vec::new();
        for (option, key) in [("--days", "days"), ("--limit", "limit")] {
            if let Some(value) = options.value(option) {
                match value.trim().parse::<u32>() {
                    Ok(number) if number > 0 => params.push((key, number.to_string())),
                    _ => {
                        self.error(&format!(
                            "Error: {option} value '{value}' is not a whole number above 0"
                        ));
                        return Ok(1);
                    }
                }
            }
        }
        if let Some(value) = options.value("--direction") {
            let direction = match value.trim().to_ascii_lowercase().as_str() {
                "in" | "inbound" | "incoming" => "in",
                "out" | "outbound" | "outgoing" => "out",
                _ => {
                    self.error("Error: --direction takes in or out");
                    return Ok(1);
                }
            };
            params.push(("direction", direction.to_string()));
        }
        for (option, key) in [("--process", "process"), ("--search", "search")] {
            if let Some(value) = options.value(option).filter(|v| !v.trim().is_empty()) {
                params.push((key, transport::escape_data_string(value.trim())));
            }
        }
        let path = with_query("/api/v1/url-log", &params);
        self.get_json(&path)
    }

    fn show_ports(&mut self, args: &[String]) -> CliResult {
        let port = match args {
            [] => None,
            [raw] => match raw.trim().parse::<u16>() {
                Ok(value) if value > 0 => Some(value),
                _ => {
                    let line = "Error: port must be a number from 1 to 65535";
                    self.error(&line);
                    return Ok(1);
                }
            },
            _ => {
                let line = "Usage: onl ports [PORT]";
                self.error(&line);
                return Ok(1);
            }
        };
        let path = match port {
            Some(value) => format!("/api/v1/ports?port={value}"),
            None => "/api/v1/ports".to_string(),
        };
        let (succeeded, body) = self.send_with_pipe_fallback(HttpMethod::Get, &path, None)?;
        if !succeeded {
            self.print_formatted(&body);
            return Ok(1);
        }
        let Ok(rows) = serde_json::from_str::<Vec<serde_json::Value>>(&body) else {
            self.print_formatted(&body);
            return Ok(0);
        };
        if rows.is_empty() {
            let line = match port {
                Some(value) => format!("No socket is using port {value}."),
                None => "No sockets found.".to_string(),
            };
            let _ = writeln!(self.console.stdout, "{line}");
            return Ok(0);
        }
        let mut table: Vec<(String, String, String, String, String)> = rows
            .iter()
            .map(|row| {
                let text = |name: &str| {
                    row.get(name)
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string()
                };
                let protocol = text("protocol");
                let address = text("localAddress");
                let port = row
                    .get("localPort")
                    .and_then(|v| v.as_u64())
                    .map(|v| v.to_string())
                    .unwrap_or_default();
                let local = if address.contains(':') {
                    format!("[{address}]:{port}")
                } else {
                    format!("{address}:{port}")
                };
                let pid = row
                    .get("processId")
                    .and_then(|v| v.as_u64())
                    .map(|v| v.to_string())
                    .unwrap_or_default();
                let process = text("processName");
                (protocol, local, port, pid, process)
            })
            .collect();
        table.sort_by(|a, b| {
            a.2.parse::<u32>()
                .unwrap_or(0)
                .cmp(&b.2.parse::<u32>().unwrap_or(0))
                .then_with(|| a.0.cmp(&b.0))
                .then_with(|| a.1.cmp(&b.1))
        });
        let proto_w = table.iter().map(|r| r.0.len()).max().unwrap_or(8).max(8);
        let local_w = table.iter().map(|r| r.1.len()).max().unwrap_or(13).max(13);
        let pid_w = table.iter().map(|r| r.3.len()).max().unwrap_or(3).max(3);
        let _ = writeln!(
            self.console.stdout,
            "{:<proto_w$}  {:<local_w$}  {:<pid_w$}  PROCESS",
            "PROTOCOL", "LOCAL ADDRESS", "PID"
        );
        for (protocol, local, _port, pid, process) in table {
            let _ = writeln!(
                self.console.stdout,
                "{:<proto_w$}  {:<local_w$}  {:<pid_w$}  {process}",
                protocol, local, pid
            );
        }
        Ok(0)
    }

    fn close_connections(&mut self, args: &[String]) -> CliResult {
        let (process_id, local_port) = match parse_close_connections(args) {
            Ok(parsed) => parsed,
            Err(message) => {
                self.error(&message);
                return Ok(1);
            }
        };
        let (listed, reply) = self.send_with_pipe_fallback(
            HttpMethod::Get,
            &format!("/api/v1/connections/open?pid={process_id}"),
            None,
        )?;
        if !listed {
            self.print_formatted(&reply);
            return Ok(1);
        }
        let open = match parse_open_connections(&reply) {
            Ok(list) => list,
            Err(message) => {
                let line = format!("Error: {message}");
                self.error(&line);
                return Ok(1);
            }
        };
        let mut closed = 0;
        for connection in tcp_connections_to_close(&open, local_port) {
            let body = serde_json::to_string_pretty(&connection).unwrap_or_default();
            let (succeeded, answer) = self.send_with_pipe_fallback(
                HttpMethod::Post,
                "/api/v1/connections/close",
                Some(&body),
            )?;
            // One that closed by itself meanwhile is what was asked for.
            if !succeeded
                && transport::error_of(&answer).as_deref()
                    != Some("that connection isn't open any more")
            {
                self.print_formatted(&answer);
                return Ok(1);
            }
            closed += 1;
        }
        let line = if closed == 0 {
            "No open TCP connections to close.".to_string()
        } else {
            format!("Closed {closed}.")
        };
        let _ = writeln!(self.console.stdout, "{line}");
        Ok(0)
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
            "metered" => match ask_metered_body(&args[1..]) {
                Ok(body) => self.put_json("/api/v1/ask", body.pretty()),
                Err(message) => {
                    self.error(&message);
                    Ok(1)
                }
            },
            "answer" => match ask_answer_body(&args[1..]) {
                Ok(body) => self.post_json("/api/v1/ask/answer", body.pretty()),
                Err(message) => {
                    self.error(&message);
                    Ok(1)
                }
            },
            _ => Ok(self.no_such_command(&format!("ask {}", args[0]))),
        }
    }

    // ---- pc-limit ----

    fn handle_pc_limit(&mut self, args: &[String]) -> CliResult {
        if args.is_empty() || args[0].eq_ignore_ascii_case("show") {
            let result = self.get_json("/api/v1/pc-limit");
            return self.with_profile_note(result);
        }
        match args[0].to_ascii_lowercase().as_str() {
            "set" => {
                let result = match pc_limit_body(&args[1..]) {
                    Ok(body) => self.put_json("/api/v1/pc-limit", body.pretty()),
                    Err(message) => {
                        self.error(&message);
                        Ok(1)
                    }
                };
                self.with_profile_note(result)
            }
            "off" => {
                let result = self.delete_json("/api/v1/pc-limit");
                self.with_profile_note(result)
            }
            "suggest" => self.get_json("/api/v1/pc-limit/suggestion"),
            "check" => self.check_round_trip(),
            _ => Ok(self.no_such_command(&format!("pc-limit {}", args[0]))),
        }
    }

    /// Shows or changes the limit for every profile, then says when the active one goes by its own.
    fn with_profile_note(&mut self, result: CliResult) -> CliResult {
        let outcome = result?;
        if outcome == 1 {
            return Ok(outcome);
        }
        let (succeeded, profiles) =
            self.send_with_pipe_fallback(HttpMethod::Get, "/api/v1/profiles", None)?;
        if succeeded {
            let mut err = &mut *self.console.stderr;
            note_profile_pc_limit(&profiles, &mut err);
        }
        Ok(outcome)
    }

    fn check_round_trip(&mut self) -> CliResult {
        if !is_this_pc(&self.base_url) {
            self.error("Error: this measures the PC it runs on, so run it on the PC with the service.");
            return Ok(1);
        }
        let configured_target = match self.send_with_pipe_fallback(HttpMethod::Get, "/api/v1/quality", None) {
            Ok((true, body)) => serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|value| {
                    value
                        .get("settings")
                        .and_then(|settings| settings.get("pingTarget"))
                        .and_then(|target| target.as_str())
                        .map(str::to_string)
                }),
            _ => None,
        }
        .and_then(|text| text.parse::<std::net::IpAddr>().ok());
        let _ = writeln!(
            self.console.stderr,
            "This sends small pings to {} while it runs.",
            roundtrip::target_description(configured_target)
        );
        let backend = self.backend;
        let base_url = self.base_url.clone();
        let api_key = self.api_key.clone();
        let pipe_allowed = self.pipe_allowed();
        let send_pipe = |command: &str, reply_timeout: Option<Duration>| {
            backend.send_pipe(command, reply_timeout)
        };
        let download_speed = || -> i64 {
            let reply = match transport::send_async(
                backend.http(),
                &base_url,
                api_key.as_deref(),
                pipe_allowed,
                HttpMethod::Get,
                "/api/v1/snapshot",
                None,
                &send_pipe,
                Duration::from_secs(5),
            ) {
                Ok(reply) => reply,
                Err(_) => return 0,
            };
            if !reply.succeeded {
                return 0;
            }
            let Ok(value) = serde_json::from_str::<Value>(&reply.body) else {
                return 0;
            };
            value
                .get("internetDownloadBytesPerSecond")
                .and_then(|v| v.as_i64())
                .or_else(|| value.get("totalDownloadBytesPerSecond").and_then(|v| v.as_i64()))
                .unwrap_or(0)
        };
        let ping = move || roundtrip::ping(configured_target);
        let mut delay = || std::thread::sleep(Duration::from_millis(500));
        let report = {
            let mut check = roundtrip::Check {
                ping: &ping,
                download_speed: &download_speed,
                delay: &mut delay,
            };
            let mut step = |step: roundtrip::RoundTripStep, quiet: Option<i64>| {
                let _ = writeln!(
                    self.console.stderr,
                    "{}",
                    roundtrip::step_text(step, quiet)
                );
            };
            check.run(&mut step)
        };
        let text = roundtrip::report_text(&report);
        if report.outcome == roundtrip::RoundTripOutcome::Done {
            let _ = writeln!(self.console.stdout, "{text}");
            Ok(0)
        } else {
            let _ = writeln!(self.console.stderr, "{text}");
            Ok(1)
        }
    }

    // ---- profiles ----

    fn handle_profiles(&mut self, args: &[String]) -> CliResult {
        if args.is_empty() || args[0].eq_ignore_ascii_case("list") {
            return self.get_json("/api/v1/profiles");
        }
        if args[0].eq_ignore_ascii_case("when") {
            return match profile_triggers_body(&args[1..]) {
                Ok((name, body)) => self.put_json(
                    &format!(
                        "/api/v1/profiles/{}/triggers",
                        transport::escape_data_string(&name)
                    ),
                    body.pretty(),
                ),
                Err(message) => {
                    self.error(&message);
                    Ok(1)
                }
            };
        }
        if args[0].eq_ignore_ascii_case("pc-limit") {
            return match profile_pc_limit(&args[1..]) {
                Ok((name, Some(body))) => self.put_json(
                    &format!(
                        "/api/v1/profiles/{}/pc-limit",
                        transport::escape_data_string(&name)
                    ),
                    body.pretty(),
                ),
                Ok((name, None)) => self.delete_json(&format!(
                    "/api/v1/profiles/{}/pc-limit",
                    transport::escape_data_string(&name)
                )),
                Err(message) => {
                    self.error(&message);
                    Ok(1)
                }
            };
        }
        if let Err(message) = commands::parse_options(&args[1..], &[], &[], &[], 1) {
            self.error(&message);
            return Ok(1);
        }
        match args[0].to_ascii_lowercase().as_str() {
            "add" | "create" => {
                if args.len() < 2 || args[1].trim().is_empty() {
                    self.error("Error: give a profile name (for example `onl profile add Gaming`).");
                    return Ok(1);
                }
                let mut body = OrderedObject::new();
                body.insert("name", Value::from(args[1].clone()));
                self.post_json("/api/v1/profiles", body.pretty())
            }
            "use" | "switch" => {
                if args.len() < 2 || args[1].trim().is_empty() {
                    self.error("Error: give a profile name (for example `onl profile use Gaming`).");
                    return Ok(1);
                }
                let mut body = OrderedObject::new();
                body.insert("name", Value::from(args[1].clone()));
                self.put_json("/api/v1/profiles/active", body.pretty())
            }
            "automatic" | "auto" if args.len() == 1 => {
                let mut body = OrderedObject::new();
                body.insert("automatic", Value::from(true));
                self.put_json("/api/v1/profiles/active", body.pretty())
            }
            "delete" | "remove" => {
                if args.len() < 2 || args[1].trim().is_empty() {
                    self.error("Error: give a profile name to delete.");
                    return Ok(1);
                }
                self.delete_json(&format!(
                    "/api/v1/profiles/{}",
                    transport::escape_data_string(&args[1])
                ))
            }
            _ => Ok(self.no_such_command(&format!("profile {}", args[0]))),
        }
    }

    // ---- pause / resume ----

    fn pause_engine(&mut self, args: &[String]) -> CliResult {
        let options = match commands::parse_options(args, &["--for"], &[], &["--stay-paused"], 0) {
            Ok(options) => options,
            Err(message) => {
                self.error(&message);
                return Ok(1);
            }
        };
        let stay = options.has("--stay-paused");
        let mut path = format!("/api/v1/engine/pause?stay={stay}");
        if let Some(raw) = options.value("--for") {
            let Some(seconds) = parse_duration_seconds(raw) else {
                let line = format!(
                    "Error: --for value '{raw}' isn't valid (use forms like 15m, 1h, or 2h)"
                );
                self.error(&line);
                return Ok(1);
            };
            path.push_str(&format!("&forSeconds={seconds}"));
        }
        let (succeeded, body) = self.post_empty(&path)?;
        self.print_formatted(&body);
        if !succeeded {
            return Ok(1);
        }
        let mut error = &mut *self.console.stderr;
        Ok(pause_outcome(&body, &mut error, stay))
    }

    fn resume_engine(&mut self) -> CliResult {
        let (succeeded, body) = self.post_empty("/api/v1/engine/resume")?;
        self.print_formatted(&body);
        if !succeeded {
            return Ok(1);
        }
        let mut error = &mut *self.console.stderr;
        Ok(resume_outcome(&body, &mut error))
    }

    // ---- auto-pause ----

    fn handle_auto_pause(&mut self, args: &[String]) -> CliResult {
        if args.is_empty()
            || args[0].eq_ignore_ascii_case("list")
            || args[0].eq_ignore_ascii_case("status")
        {
            return self.get_json("/api/v1/auto-pause");
        }
        let (ok, current_body) =
            self.send_with_pipe_fallback(HttpMethod::Get, "/api/v1/auto-pause", None)?;
        let current = if ok {
            match AutoPauseConfig::parse_json(&current_body) {
                Ok(config) => Some(config),
                Err(_) => None,
            }
        } else {
            None
        };
        let Some(current) = current else {
            self.print_formatted(&current_body);
            return Ok(1);
        };
        let updated = match apply_auto_pause_args(&current, args) {
            Ok(updated) => updated,
            Err(message) => {
                self.error(&message);
                return Ok(1);
            }
        };
        self.put_json("/api/v1/auto-pause", updated.to_body())
    }

    // ---- metered networks ----

    fn handle_metered(&mut self, args: &[String]) -> CliResult {
        const PATH: &str = "/api/v1/metered-networks";
        if args.is_empty() || args[0].eq_ignore_ascii_case("list") {
            return self.get_json(PATH);
        }
        let verb = args[0].to_ascii_lowercase();
        if verb != "add" && verb != "remove" {
            return Ok(self.no_such_command(&format!("metered {}", args[0])));
        }
        let options = match commands::parse_options(&args[1..], &[], &[], &[], 1) {
            Ok(options) => options,
            Err(message) => {
                self.error(&message);
                return Ok(1);
            }
        };
        let mut names = options.arguments.clone();
        if names.is_empty() {
            let (answered, status) =
                self.send_with_pipe_fallback(HttpMethod::Get, "/api/v1/status", None)?;
            if !answered {
                self.print_formatted(&status);
                return Ok(1);
            }
            if let Ok(value) = serde_json::from_str::<Value>(&status) {
                if let Some(list) = value
                    .get("network")
                    .and_then(|n| n.get("networkNames"))
                    .and_then(|n| n.as_array())
                {
                    names = list
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect();
                }
            }
            if names.is_empty() {
                self.error("Error: the PC isn't on a network the service can name. Give the name Windows shows, like `onl metered add \"My phone\"`.");
                return Ok(1);
            }
        }
        let (ok, body) = self.send_with_pipe_fallback(HttpMethod::Get, PATH, None)?;
        if !ok {
            self.print_formatted(&body);
            return Ok(1);
        }
        let current = match parse_metered_names(&body) {
            Ok(current) => current,
            Err(message) => {
                let line = format!("Error: {message}");
                self.error(&line);
                return Ok(1);
            }
        };
        let changed = change_metered_names(&current, &names, verb == "add");
        self.put_json(PATH, metered_names_body(&changed).pretty())
    }

    // ---- backup / restore ----

    fn back_up(&mut self, args: &[String]) -> CliResult {
        const PATH: &str = "/api/v1/backup";
        let options = match commands::parse_options(args, &[], &[], &[], 1) {
            Ok(options) => options,
            Err(message) => {
                self.error(&message);
                return Ok(1);
            }
        };
        let Some(file) = options.arguments.first() else {
            return self.get_json(PATH);
        };
        let (succeeded, body) = self.send_with_pipe_fallback(HttpMethod::Get, PATH, None)?;
        if !succeeded {
            self.print_formatted(&body);
            return Ok(1);
        }
        let full = diagnose::absolute_path(file);
        let content = match serde_json::from_str::<Value>(&body) {
            Ok(value) => serde_json::to_string_pretty(&value).unwrap_or(body),
            Err(_) => body,
        };
        std::fs::write(&full, content).map_err(|e| CliError::Io(e.to_string()))?;
        let _ = writeln!(self.console.stdout, "Saved to {full}");
        Ok(0)
    }

    fn restore(&mut self, args: &[String]) -> CliResult {
        let options = match commands::parse_options(args, &[], &[], &["--preview"], 1) {
            Ok(options) => options,
            Err(message) => {
                self.error(&message);
                return Ok(1);
            }
        };
        let Some(json) = self.read_import(options.arguments.first().map(String::as_str))? else {
            return Ok(1);
        };
        let preview = if options.has("--preview") { "True" } else { "False" };
        self.post_json(&format!("/api/v1/restore?preview={preview}"), json)
    }

    // ---- history ----

    fn handle_history(&mut self, args: &[String]) -> CliResult {
        if args.is_empty() || args[0].eq_ignore_ascii_case("show") {
            return self.get_json("/api/v1/history");
        }
        let parsed = if args[0].eq_ignore_ascii_case("set") {
            history_change(&args[1..])
        } else if args[0].starts_with("--") {
            history_keep_change(args)
        } else {
            return Ok(self.no_such_command(&format!("history {}", args[0])));
        };
        let (hourly, daily) = match parsed {
            Ok(change) => change,
            Err(message) => {
                self.error(&message);
                return Ok(1);
            }
        };
        let body = history_body(hourly, daily);
        let (succeeded, reply) = self.send_with_pipe_fallback(
            HttpMethod::Put,
            "/api/v1/history",
            Some(&body.pretty()),
        )?;
        self.print_formatted(&reply);
        if succeeded {
            if let Some(note) = history_removal_note(&reply) {
                let _ = writeln!(self.console.stderr, "{note}");
            }
        }
        let console = &mut *self.console;
        Ok(change_outcome(succeeded, &reply, &mut *console.stderr))
    }

    // ---- connection quality and speed test ----

    fn handle_quality(&mut self, args: &[String]) -> CliResult {
        if args.is_empty() || args[0].eq_ignore_ascii_case("show") {
            return self.get_json("/api/v1/quality");
        }
        if !args[0].eq_ignore_ascii_case("set") {
            return Ok(self.no_such_command(&format!("quality {}", args[0])));
        }
        let options = match commands::parse_options(
            &args[1..],
            &["--ping", "--target", "--speedtest", "--speedtest-url"],
            &[],
            &[],
            0,
        ) {
            Ok(options) => options,
            Err(message) => {
                self.error(&message);
                return Ok(1);
            }
        };
        let mut body = serde_json::Map::new();
        if let Some(value) = options.value("--ping") {
            let on = match value.trim().to_ascii_lowercase().as_str() {
                "on" | "true" | "1" | "yes" => true,
                "off" | "false" | "0" | "no" => false,
                _ => {
                    self.error("Error: --ping takes on or off");
                    return Ok(1);
                }
            };
            body.insert("latencyMonitoring".into(), Value::from(on));
        }
        if let Some(value) = options.value("--target") {
            match onl_core::models::normalize_ping_target(value) {
                Ok(target) => {
                    body.insert("pingTarget".into(), Value::from(target.unwrap_or_default()));
                }
                Err(message) => {
                    self.error(&format!("Error: --target: {message}"));
                    return Ok(1);
                }
            }
        }
        if let Some(value) = options.value("--speedtest") {
            let schedule = match value.trim().to_ascii_lowercase().as_str() {
                "off" | "never" => onl_core::models::SpeedTestSchedule::Off,
                "6h" | "every6hours" => onl_core::models::SpeedTestSchedule::Every6Hours,
                "daily" | "day" => onl_core::models::SpeedTestSchedule::Daily,
                _ => {
                    self.error("Error: --speedtest takes off, 6h or daily");
                    return Ok(1);
                }
            };
            body.insert(
                "speedTestSchedule".into(),
                serde_json::to_value(schedule).unwrap_or(Value::Null),
            );
        }
        if let Some(value) = options.value("--speedtest-url") {
            let value = if value.trim().eq_ignore_ascii_case("default")
                || value.trim().eq_ignore_ascii_case("cloudflare")
            {
                ""
            } else {
                value
            };
            match onl_core::models::normalize_speed_test_base_url(value) {
                Ok(url) => {
                    body.insert("speedTestBaseUrl".into(), Value::from(url.unwrap_or_default()));
                }
                Err(message) => {
                    self.error(&format!("Error: --speedtest-url: {message}"));
                    return Ok(1);
                }
            }
        }
        if body.is_empty() {
            self.error("Error: give at least one of --ping, --target, --speedtest or --speedtest-url");
            return Ok(1);
        }
        self.put_json("/api/v1/quality", Value::Object(body).to_string())
    }

    fn run_speed_test(&mut self, args: &[String]) -> CliResult {
        let options = match commands::parse_options(args, &[], &[], &["--json"], 0) {
            Ok(options) => options,
            Err(message) => {
                self.error(&message);
                return Ok(1);
            }
        };
        let as_json = options.has("--json");
        let _ = writeln!(
            self.console.stderr,
            "Speed test started. This uses about 25 MB download and 10 MB upload."
        );
        let (started_ok, reply) = self.send_with_pipe_fallback(
            HttpMethod::Post,
            "/api/v1/speedtest",
            Some(""),
        )?;
        if !started_ok {
            self.print_formatted(&reply);
            let console = &mut *self.console;
            return Ok(change_outcome(false, &reply, &mut *console.stderr));
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(75);
        loop {
            let (ok, body) = self.send_with_pipe_fallback(HttpMethod::Get, "/api/v1/quality", None)?;
            if !ok {
                self.print_formatted(&body);
                let console = &mut *self.console;
                return Ok(change_outcome(false, &body, &mut *console.stderr));
            }
            let Ok(value) = serde_json::from_str::<Value>(&body) else {
                self.print_formatted(&body);
                return Ok(1);
            };
            let running = value
                .get("speedTestRunning")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if !running {
                let Some(result) = value
                    .get("speedTests")
                    .and_then(|v| v.as_array())
                    .and_then(|tests| tests.first())
                    .cloned()
                else {
                    self.error("Error: the speed test finished without a result");
                    return Ok(1);
                };
                if as_json {
                    self.print_formatted(&serde_json::to_string(&result).unwrap_or_else(|_| "{}".into()));
                    return Ok(0);
                }
                let lines = speed_test_summary(&result);
                for line in &lines.0 {
                    let _ = writeln!(self.console.stdout, "{line}");
                }
                if let Some(error) = lines.1 {
                    self.error(&format!("Error: {error}"));
                    return Ok(1);
                }
                return Ok(0);
            }
            if std::time::Instant::now() >= deadline {
                self.error("Error: the speed test didn't finish in 75 seconds");
                return Ok(1);
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }

    // ---- data remove ----

    fn run_data(&mut self, args: &[String]) -> CliResult {
        let target = data::Target::this_pc();
        let backend = self.backend;
        let send_pipe = |command: &str| backend.send_pipe(command, None);
        let console = &mut *self.console;
        let code = data::run_with(
            args,
            &target,
            &mut *console.stdout,
            &mut *console.stderr,
            &send_pipe,
        );
        Ok(code)
    }

    // ---- update ----

    fn run_update(&mut self, args: &[String]) -> i32 {
        let current = update::Version::new(1, 3, 1);
        let backend = update::RealUpdateBackend;
        let console = &mut *self.console;
        update::run_with(
            args,
            current,
            &backend,
            &mut *console.stdout,
            &mut *console.stderr,
        )
    }

    // ---- api-key / virustotal-key ----

    fn run_api_key(&mut self, args: &[String]) -> CliResult {
        self.run_saved_key(args, false)
    }

    fn run_virustotal_key(&mut self, args: &[String]) -> CliResult {
        self.run_saved_key(args, true)
    }

    fn run_saved_key(&mut self, args: &[String], virustotal: bool) -> CliResult {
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
        let code = if virustotal {
            api_key::run_virustotal(args, &mut terminal, &send_pipe)
        } else {
            api_key::run(args, &mut terminal, &send_pipe)
        };
        Ok(code)
    }

    // ---- selftest ----

    fn run_self_test(&mut self, args: &[String]) -> CliResult {
        let options = match commands::parse_options(args, &["--limit"], &[], &[], 0) {
            Ok(options) => options,
            Err(message) => {
                self.error(&message);
                return Ok(1);
            }
        };
        let limit_bytes = match commands::try_speed_option(&options, "--limit", false) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => 256 * 1024,
            Err(message) => {
                self.error(&message);
                return Ok(1);
            }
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
            test.run(limit_bytes, &CancelToken::default())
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
        let options = match commands::parse_options(
            args,
            &["--output", "-o"],
            &[],
            &["--include-apps"],
            0,
        ) {
            Ok(options) => options,
            Err(message) => {
                self.error(&message);
                return Ok(1);
            }
        };
        let include_apps = options.has("--include-apps");
        let output_path = options
            .value("--output")
            .or_else(|| options.value("-o"))
            .map(str::to_string)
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
        let sources = BackendSources { backend };
        let result = diagnose::create_bundle(
            &output_path,
            include_apps,
            &data_dir,
            &fetch,
            &sources,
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
                for caution in &result.cautions {
                    let _ = writeln!(console.stderr, "Warning: {caution}");
                }
                Ok(0)
            }
            Err(message) => Err(CliError::Io(message)),
        }
    }
}

/// The diagnose sources the CLI uses: Windows things from the real machine, and the account list,
/// running services and driver events through the backend (which `MockBackend` keeps empty).
struct BackendSources<'a> {
    backend: &'a dyn Backend,
}

impl<'a> diagnose::DiagnoseSources for BackendSources<'a> {
    fn windows_build(&self) -> Result<String, String> {
        diagnose::RealSources.windows_build()
    }
    fn memory_integrity(&self) -> Result<String, String> {
        diagnose::RealSources.memory_integrity()
    }
    fn antivirus(&self) -> Result<String, String> {
        diagnose::RealSources.antivirus()
    }
    fn service_events(&self) -> Result<String, String> {
        diagnose::RealSources.service_events()
    }
    fn query_service(&self, name: &str) -> Result<String, String> {
        self.backend.diagnose_query_service(name)
    }
    fn query_service_config(&self, name: &str) -> Result<String, String> {
        self.backend.diagnose_query_service_config(name)
    }
    fn last_self_test_file(&self) -> String {
        diagnose::RealSources.last_self_test_file()
    }
    fn running_services(&self) -> Result<String, String> {
        self.backend.running_services()
    }
    fn accounts(&self) -> Result<Vec<diagnose::LocalAccount>, String> {
        self.backend.accounts()
    }
    fn driver_block_events(&self) -> Result<Vec<diagnose::DriverBlockEvent>, String> {
        self.backend.driver_block_events()
    }
}

/// How many words a command that takes nothing after them has, or None for one that does and reads
/// the rest itself.
pub fn words_of_plain_command(args: &[String]) -> Option<usize> {
    let first = args[0].to_ascii_lowercase();
    let second = args.get(1).map(|s| s.to_ascii_lowercase());
    let second_ref = second.as_deref();
    match (first.as_str(), second_ref) {
        ("status" | "snapshot" | "processes" | "quotas" | "alerts" | "health" | "resume", _) => Some(1),
        ("rules", Some("list" | "export" | "missing")) => Some(2),
        ("groups", Some("list")) => Some(2),
        ("connections", Some("log")) => Some(2),
        ("ask", Some("status" | "on" | "off")) => Some(2),
        ("auto-pause", Some("list" | "status")) => Some(2),
        ("metered", Some("list")) => Some(2),
        ("profile" | "profiles", Some("list")) => Some(2),
        ("pc-limit", Some("show" | "off" | "suggest" | "check")) => Some(2),
        ("data", Some("remove")) => Some(2),
        ("history", Some("show")) => Some(2),
        _ => None,
    }
}



pub fn is_this_pc(base_url: &str) -> bool {
    let rest = base_url.split("://").nth(1).unwrap_or(base_url);
    let authority = rest.split('/').next().unwrap_or("");
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

/// 0 when a change is made and saved, 1 when it was turned down, and 2 when it's in force but the
/// service couldn't save it. Why goes to stderr.
pub fn change_outcome(succeeded: bool, body: &str, error: &mut dyn Write) -> i32 {
    if !succeeded {
        return 1;
    }
    let Some(message) = service_problem(body) else {
        return 0;
    };
    let _ = writeln!(error, "Warning: {message}");
    2
}

/// The `notSaved.message` a reply carries, or None when the change was saved (or the reply isn't JSON).
pub fn service_problem(body: &str) -> Option<String> {
    let value: Value = serde_json::from_str(body).ok()?;
    let problem = value.get("notSaved")?.as_object()?;
    if let Some(message) = problem.get("message").and_then(|v| v.as_str()) {
        if !message.trim().is_empty() {
            return Some(message.to_string());
        }
    }
    let file = problem
        .get("file")
        .and_then(|v| v.as_str())
        .unwrap_or("its file");
    let reason = problem
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown reason");
    let kind = problem.get("kind").and_then(|v| v.as_str()).unwrap_or("change");
    Some(match kind {
        "quotaUse" => format!(
            "How much of each data cap is used couldn't be saved to {file}, so a restart would bring back an older count: {reason}"
        ),
        "history" => format!(
            "What apps used couldn't be written to {file}, so the history leaves it out: {reason}"
        ),
        "routedTraffic" => format!(
            "Traffic this PC passes on for other devices doesn't count toward the whole-PC limit, because it couldn't be watched: {reason}"
        ),
        _ => format!(
            "What you changed is in force but couldn't be saved to {file}, so a restart will lose it: {reason}"
        ),
    })
}

pub const DRIVER_PLANNED_BLOCK_TEXT: &str = "Windows recorded that its driver policy would block the WinDivert driver OpenNetLimit-RS uses. Limits keep working while it only records, and its countdown to blocking starts over each time it sees the driver load. Only a PC that gets through the whole countdown (30 days and 250 hours of use) without the driver, or one that already blocks, can refuse it. What to do: https://github.com/SysAdminDoc/OpenNetLimit/blob/main/docs/enterprise-driver-deployment.md#windows-plans-to-block-the-driver";

/// Says in words what `driverBlockWarnedAt` in the status means, while the engine runs, on stderr.
pub fn note_planned_driver_block(status_json: &str, error: &mut dyn Write) {
    let Ok(status) = serde_json::from_str::<Value>(status_json) else {
        return;
    };
    if status.get("running") != Some(&Value::Bool(true)) {
        return;
    }
    let warned = matches!(status.get("driverBlockWarnedAt"), Some(Value::String(s)) if !s.is_empty());
    if warned {
        let _ = writeln!(error, "Note: {DRIVER_PLANNED_BLOCK_TEXT}");
    }
}

/// Says when the connection counts as metered because the user said so, on stderr.
pub fn note_metered_by_user(status_json: &str, error: &mut dyn Write) {
    let Ok(status) = serde_json::from_str::<Value>(status_json) else {
        return;
    };
    if let Some(name) = status
        .get("network")
        .and_then(|n| n.get("meteredByUser"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
    {
        let _ = writeln!(
            error,
            "Note: '{name}' counts as metered because you set it. `onl metered remove` goes back to what Windows says."
        );
    }
}

/// Names the other traffic shapers running on the PC and where to turn them off, on stderr.
pub fn note_traffic_shapers(running_services: &str, error: &mut dyn Write) {
    for (_, caution) in diagnose::traffic_shapers_in(running_services) {
        let _ = writeln!(error, "Note: {caution}");
    }
}

/// Says when the active profile has its own whole-PC limit, which takes the place of the usual one.
pub fn note_profile_pc_limit(profiles_json: &str, error: &mut dyn Write) {
    let Ok(value) = serde_json::from_str::<Value>(profiles_json) else {
        return;
    };
    let active = value
        .get("profiles")
        .and_then(|p| p.as_array())
        .and_then(|list| {
            list.iter().find(|p| {
                p.get("isActive").and_then(|v| v.as_bool()) == Some(true)
                    && p.get("pcLimit").map(|v| !v.is_null()).unwrap_or(false)
            })
        });
    if let Some(profile) = active {
        if let Some(name) = profile.get("name").and_then(|v| v.as_str()) {
            let _ = writeln!(
                error,
                "Note: the profile {name} is active and has its own whole-PC limit, so this one waits until another profile takes over. `onl profile list` shows it."
            );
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

/// Lines to print for one speed test result, and its error message when it failed.
fn speed_test_summary(result: &Value) -> (Vec<String>, Option<String>) {
    let text = |key: &str| result.get(key).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let number = |key: &str| result.get(key).and_then(|v| v.as_i64()).unwrap_or(0);
    let mbps = |bytes_per_second: i64| bytes_per_second as f64 * 8.0 / 1_000_000.0;
    let mut lines = Vec::new();
    let error = result
        .get("error")
        .and_then(|v| v.as_str())
        .filter(|e| !e.is_empty())
        .map(str::to_string);
    let ping = result.get("pingMs").and_then(|v| v.as_i64());
    let jitter = result.get("jitterMs").and_then(|v| v.as_i64());
    let mut header = format!("Server: {}", text("server"));
    if let Some(ping) = ping {
        header.push_str(&format!(", ping {ping} ms"));
        if let Some(jitter) = jitter {
            header.push_str(&format!(" (jitter {jitter} ms)"));
        }
    }
    lines.push(header);
    lines.push(format!(
        "Download: {:.1} Mbps ({:.2} MB/s)",
        mbps(number("downloadBytesPerSecond")),
        number("downloadBytesPerSecond") as f64 / 1_048_576.0
    ));
    lines.push(format!(
        "Upload: {:.1} Mbps ({:.2} MB/s)",
        mbps(number("uploadBytesPerSecond")),
        number("uploadBytesPerSecond") as f64 / 1_048_576.0
    ));
    (lines, error)
}

fn with_query(base: &str, params: &[(&str, String)]) -> String {
    if params.is_empty() {
        return base.to_string();
    }
    let query: Vec<String> = params
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect();
    format!("{base}?{}", query.join("&"))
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
        routes: RefCell<Option<Box<dyn Fn(HttpMethod, &str) -> (u16, String)>>>,
        running_services: Option<String>,
        accounts: Vec<diagnose::LocalAccount>,
        driver_events: Vec<diagnose::DriverBlockEvent>,
        service_config: Option<String>,
        driver_config: Option<String>,
        service_state: Option<String>,
        driver_state: Option<String>,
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
                routes: RefCell::new(None),
                running_services: None,
                accounts: Vec::new(),
                driver_events: Vec::new(),
                service_config: None,
                driver_config: None,
                service_state: None,
                driver_state: None,
            }
        }
        fn with_service_config(mut self, text: &str) -> Self {
            self.service_config = Some(text.to_string());
            self
        }

        fn with_routes(
            self,
            f: impl Fn(HttpMethod, &str) -> (u16, String) + 'static,
        ) -> Self {
            *self.routes.borrow_mut() = Some(Box::new(f));
            self
        }
        fn with_running_services(mut self, text: &str) -> Self {
            self.running_services = Some(text.to_string());
            self
        }
        fn with_accounts(mut self, accounts: Vec<diagnose::LocalAccount>) -> Self {
            self.accounts = accounts;
            self
        }
        fn with_driver_events(mut self, events: Vec<diagnose::DriverBlockEvent>) -> Self {
            self.driver_events = events;
            self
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
            if let Some(routes) = self.routes.borrow().as_ref() {
                let (status, body) = routes(method, url);
                return Ok(HttpReply { status, body });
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
        fn running_services(&self) -> Result<String, String> {
            Ok(self.running_services.clone().unwrap_or_default())
        }
        fn accounts(&self) -> Result<Vec<diagnose::LocalAccount>, String> {
            Ok(self.accounts.clone())
        }
        fn driver_block_events(&self) -> Result<Vec<diagnose::DriverBlockEvent>, String> {
            Ok(self.driver_events.clone())
        }
        fn diagnose_query_service(&self, name: &str) -> Result<String, String> {
            Ok(if name == "WinDivert" {
                self.driver_state.clone().unwrap_or_default()
            } else {
                self.service_state.clone().unwrap_or_default()
            })
        }
        fn diagnose_query_service_config(&self, name: &str) -> Result<String, String> {
            Ok(if name == "WinDivert" {
                self.driver_config.clone().unwrap_or_default()
            } else {
                self.service_config.clone().unwrap_or_default()
            })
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
            (vec!["help"], 0),
            (vec!["--help"], 0),
            (vec!["-h"], 0),
        ] {
            let r = run(&args, MockBackend::ok("{}"));
            assert_eq!(r.code, expected, "{args:?}");
            assert!(r.out.starts_with("OpenNetLimit-RS CLI: scriptable bandwidth rule management\n"), "{args:?}");
            assert!(r.out.contains("Usage: onl <command> [options]"));
            assert!(r.out.ends_with("Turns update off, in the app too\n"), "{args:?}");
            assert_eq!(r.err, "");
            assert_eq!(r.backend.http_count(), 0);
        }
        // An unknown command names itself on stderr and prints no usage.
        let r = run(&["bogus"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert_eq!(r.out, "");
        assert_eq!(
            r.err,
            "Error: there's no 'bogus' command. Run `onl help` for the ones there are.\n"
        );
        assert_eq!(r.backend.http_count(), 0);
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
            "Error: No connection could be made because the target machine actively refused it. (127.0.0.1:47719)\nIs the OpenNetLimit-RS service running?\n"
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
        let cases: [(&[&str], &str); 8] = [
            (&["rules", "add"], "Error: give --process or --service (one of them)"),
            (&["rules", "add", "--process", "a", "--service", "b"], "Error: give --process or --service (one of them)"),
            (&["rules", "add", "--process", "a", "--download", "x"], "Error: --download value 'x' is not a speed. Use a whole number of KB/s, like 1500, or say the unit, like 20Mbps or 2.5MB/s"),
            (&["rules", "add", "--process", "a", "--upload", "x"], "Error: --upload value 'x' is not a speed. Use a whole number of KB/s, like 1500, or say the unit, like 20Mbps or 2.5MB/s"),
            (&["rules", "add", "--process", "a", "--priority", "x"], "Error: --priority value 'x' isn't Low, Normal or High"),
            (&["rules", "add", "--process", "a", "--port", "x"], "Error: --port value 'x' won't do. \"x\" isn't a port. Use one like 443, a range like 27015-27050, or a list like 80, 443, 8000-8100."),
            (&["rules", "add", "--process", "a", "--bogus", "1"], "Error: there's no --bogus option here. Run `onl help` for the ones there are."),
            (&["rules", "add", "--process", "a", "--download", "20mb"], "Error: --download value '20mb' could mean bits or bytes. Write 20Mbps for megabits or 2.5MB/s for megabytes"),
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
        assert!(r.err.contains("--network needs a value after it"), "{}", r.err);
    }

    #[test]
    fn rules_remove_requires_id_and_escapes_it() {
        let r = run(&["rules", "remove"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert_eq!(
            r.err,
            "Error: give a rule ID, or --missing for every rule whose program is gone\n"
        );
        let r = run(&["rules", "remove", "a", "--missing"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert_eq!(r.err, "Error: give a rule ID or --missing, not both\n");
        let r = run(&["rules", "delete", "a b/c"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].0, HttpMethod::Delete);
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/api/v1/rules/a%20b%2Fc");
    }

    #[test]
    fn rules_unknown_subcommand_names_itself_on_stderr() {
        let r = run(&["rules", "update"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert_eq!(r.out, "");
        assert_eq!(
            r.err,
            "Error: there's no 'rules update' command. Run `onl help` for the ones there are.\n"
        );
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
        // A mistyped flag is refused instead of silently importing without --replace.
        let r = run(&["rules", "import", file.to_str().unwrap(), "--REPLACE"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0);
        assert_eq!(r.backend.http_calls.borrow()[0].1, "http://127.0.0.1:47719/api/v1/rules/import?replace=True");
        let r = run(&["rules", "import", file.to_str().unwrap(), "--replce"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert!(r.err.contains("there's no --replce option"));
        let r = run(&["rules", "import", tmp.join("missing.json").to_str().unwrap()], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert!(r.err.contains("there's no file"), "{}", r.err);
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
    fn stats_unknown_subcommand_reports_error_without_request() {
        let r = run(&["stats"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert_eq!(r.err, "Error: say which stats: top, hourly or daily.\n");
        assert_eq!(r.out, "");
        assert_eq!(r.backend.http_count(), 0);
        let r = run(&["stats", "weekly"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert_eq!(r.err, "Error: there are no 'weekly' stats. Use top, hourly or daily.\n");
        assert_eq!(r.backend.http_count(), 0);
        let r = run(&["stats", "hourly", "--days", "7"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert!(r.err.contains("there's no --days option here"), "{}", r.err);
        let r = run(&["stats", "top", "--days", "x"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert_eq!(r.err, "Error: --days value 'x' is not a whole number above 0\n");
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
        for bad in ["abc", "-1", "1.5", " 5"] {
            let r = run(&["connections", "open", "--pid", bad], MockBackend::ok("[]"));
            assert_eq!(r.code, 1, "{bad:?}");
            assert_eq!(r.err, format!("Error: --pid value '{bad}' is not a process ID\n"));
            assert_eq!(r.backend.http_count(), 0);
        }
        // An empty --pid value is a missing value.
        let r = run(&["connections", "open", "--pid", ""], MockBackend::ok("[]"));
        assert_eq!(r.code, 1);
        assert_eq!(r.err, "Error: --pid needs a value after it\n");
        let r = run(&["connections", "bogus"], MockBackend::ok("[]"));
        assert_eq!(r.code, 1);
        assert_eq!(
            r.err,
            "Error: there's no 'connections bogus' command. Run `onl help` for the ones there are.\n"
        );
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
        assert_eq!(
            r.err,
            "Error: there's no 'ask maybe' command. Run `onl help` for the ones there are.\n"
        );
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
            Some("{\n  \"downloadBytesPerSecond\": 1048576,\n  \"uploadBytesPerSecond\": 0,\n  \"includeLan\": true,\n  \"followLine\": false\n}")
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
        assert_eq!(
            r.err,
            "Error: there's no 'pc-limit bogus' command. Run `onl help` for the ones there are.\n"
        );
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
        assert!(r.err.starts_with("Error: couldn't reach the OpenNetLimit-RS service on this PC."));
    }

    #[test]
    fn selftest_rejects_bad_limit_before_touching_the_service() {
        for value in ["0", "-5", "abc", "1.5"] {
            let r = run(&["selftest", "--limit", value], MockBackend::ok("{}"));
            assert_eq!(r.code, 1, "{value}");
            assert_eq!(
                r.err,
                format!("Error: --limit value '{value}' is not a speed above 0. Use a whole number of KB/s, like 1500, or say the unit, like 20Mbps or 2.5MB/s\n")
            );
            assert_eq!(r.backend.http_count(), 0);
        }
        // A valid limit with the service down fails through the self test's own message path.
        let backend = MockBackend::http_down("No connection could be made");
        let r = run_with(&["selftest", "--limit", "300"], backend, Some("k"), DEFAULT_BASE_URL, "");
        assert_eq!(r.code, 1);
        assert!(r.err.starts_with("Error: The OpenNetLimit-RS service isn't answering (No connection could be made). Is it running?"), "{}", r.err);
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

    // ---- OpenNetLimit 1.3.1 parity tests ----

    #[test]
    fn status_notes_planned_block_metered_by_user_and_traffic_shapers() {
        let status = r#"{"running":true,"driverBlockWarnedAt":"2026-12-20T08:00:00Z","network":{"metered":true,"meteredByUser":"Home WiFi"}}"#;
        let backend = MockBackend::ok(status)
            .with_running_services("SERVICE_NAME: Dhcp\nSTATE : 4 RUNNING\nSERVICE_NAME: KNDBWM\nSTATE : 4 RUNNING\n");
        let r = run(&["status"], backend);
        assert_eq!(r.code, 0);
        assert_eq!(r.out, format!("{}\n", pretty_or_raw(status)));
        assert!(r.err.contains("Note: Windows recorded that its driver policy would block the WinDivert driver"), "{}", r.err);
        assert!(r.err.contains("docs/enterprise-driver-deployment.md#windows-plans-to-block-the-driver"), "{}", r.err);
        assert!(r.err.contains("Note: 'Home WiFi' counts as metered because you set it. `onl metered remove` goes back to what Windows says."), "{}", r.err);
        assert!(r.err.contains("Note: Killer networking is running on this PC."), "{}", r.err);
        assert!(r.err.contains("Killer Intelligence Center"), "{}", r.err);

        // A paused engine gets no planned-block note, and a status from another PC gets no shaper note.
        let backend = MockBackend::ok(r#"{"running":false,"driverBlockWarnedAt":"2026-12-20T08:00:00Z","network":{"meteredByUser":"Home"}}"#)
            .with_running_services("SERVICE_NAME: KNDBWM\n");
        let r = run_with(&["status"], backend, Some("k"), "http://192.168.1.10:47719", "");
        assert_eq!(r.code, 0);
        assert!(!r.err.contains("driver policy"), "{}", r.err);
        assert!(!r.err.contains("Killer"), "{}", r.err);
        assert!(r.err.contains("counts as metered because you set it"), "{}", r.err);
    }

    #[test]
    fn mutations_that_couldnt_be_saved_warn_and_exit_two() {
        let body = r#"{"ok":true,"notSaved":{"kind":"change","file":"C:\\ProgramData\\OpenNetLimit\\rules.json","reason":"Access denied.","message":"What you changed is in force but couldn't be saved to C:\\ProgramData\\OpenNetLimit\\rules.json, so a restart will lose it: Access denied."}}"#;
        let r = run(&["rules", "add", "--process", "steam"], MockBackend::ok(body));
        assert_eq!(r.code, 2);
        assert_eq!(
            r.err,
            "Warning: What you changed is in force but couldn't be saved to C:\\ProgramData\\OpenNetLimit\\rules.json, so a restart will lose it: Access denied.\n"
        );
        let r = run(&["pc-limit", "off"], MockBackend::ok(body));
        assert_eq!(r.code, 2);
        assert!(r.err.starts_with("Warning: What you changed is in force"));
        // Read-only replies carrying notSaved don't fail.
        let r = run(&["pc-limit"], MockBackend::ok(body));
        assert_eq!(r.code, 0);
        assert_eq!(r.err, "");
        // A reply without the message falls back to the kind's words.
        let r = run(
            &["ask", "on"],
            MockBackend::ok(r#"{"ok":true,"notSaved":{"kind":"change","file":"C:\\x\\ask-mode.json","reason":"Disk full."}}"#),
        );
        assert_eq!(r.code, 2);
        assert_eq!(
            r.err,
            "Warning: What you changed is in force but couldn't be saved to C:\\x\\ask-mode.json, so a restart will lose it: Disk full.\n"
        );
    }

    #[test]
    fn rules_add_new_1_3_1_flags_and_port_list() {
        let r = run(
            &[
                "rules", "add", "--process", "steam", "--download", "20 Mbps", "--upload", "2.5 MB/s",
                "--note", "why", "--scope", "local", "--profile", "default", "--skip-pc-limit",
                "--each-process", "--each-connection", "--include-children", "--publisher", " Valve ",
                "--port", "80,443,8000-8100", "--hours", "08:00-12:00", "--hours", "13:00-17:00",
                "--days", "Mon,Wed", "--duration", "4h",
            ],
            MockBackend::ok("{}"),
        );
        assert_eq!(r.code, 0, "{}", r.err);
        let calls = r.backend.http_calls.borrow();
        let body: Value = serde_json::from_str(calls[0].3.as_deref().unwrap()).unwrap();
        assert_eq!(body["downloadBytesPerSecond"], 2_500_000);
        assert_eq!(body["uploadBytesPerSecond"], 2_621_440);
        assert_eq!(body["note"], "why");
        assert_eq!(body["trafficScope"], "Local");
        assert_eq!(body["profileName"], "Default");
        assert_eq!(body["skipPcLimit"], true);
        assert_eq!(body["limitEachProcess"], true);
        assert_eq!(body["limitEachConnection"], true);
        assert_eq!(body["includeChildren"], true);
        assert_eq!(body["publisherFilter"], "Valve");
        assert_eq!(body["remotePortFilter"], "80, 443, 8000-8100");
        assert_eq!(body["schedule"]["startTime"], "08:00:00");
        assert_eq!(body["schedule"]["endTime"], "12:00:00");
        assert_eq!(body["schedule"]["moreHours"][0]["startTime"], "13:00:00");
        assert_eq!(body["schedule"]["activeDays"], serde_json::json!(["Monday", "Wednesday"]));
        assert!(body["activeUntil"].as_str().unwrap().contains('T'));
    }

    #[test]
    fn rules_explain_and_missing_commands() {
        let reply = r#"[{"processName":"chrome","decidingRule":"11111111-1111-1111-1111-111111111111","rules":[{"rule":{"id":"11111111-1111-1111-1111-111111111111","name":"Browsers","action":0},"state":"Applies"}]}]"#;
        let r = run(&["rules", "explain", "--process", "chrome"], MockBackend::ok(reply));
        assert_eq!(r.code, 0);
        assert_eq!(r.out, "chrome\n  Decided by \"Browsers\" (limit)\n");
        assert_eq!(
            r.backend.http_calls.borrow()[0].1,
            "http://127.0.0.1:47719/api/v1/rules/explain?process=chrome"
        );
        let r = run(&["rules", "explain"], MockBackend::ok("[]"));
        assert_eq!(r.code, 1);
        assert_eq!(r.err, "Error: say which program: onl rules explain --process <name>\n");
        let r = run(&["rules", "explain", "--bogus", "x"], MockBackend::ok("[]"));
        assert_eq!(r.code, 1);
        assert!(r.err.contains("there's no --bogus option"));
        let r = run(&["rules", "explain", "--process", "chrome"], MockBackend::status(400, r#"{"error":"bad process"}"#));
        assert_eq!(r.code, 1);
        assert_eq!(r.out, "{\n  \"error\": \"bad process\"\n}\n");

        // rules missing looks on this PC only.
        let r = run_with(
            &["rules", "missing"],
            MockBackend::ok("[]"),
            Some("k"),
            "http://192.168.1.10:47719",
            "",
        );
        assert_eq!(r.code, 1);
        assert!(r.err.contains("has to point at the service here"), "{}", r.err);
        assert_eq!(r.backend.http_count(), 0);

        let r = run(&["rules", "missing"], MockBackend::ok("[]"));
        assert_eq!(r.code, 0);
        assert_eq!(r.out, "[]\n");
        let r = run(&["rules", "remove", "--missing"], MockBackend::ok("[]"));
        assert_eq!(r.code, 0);
        assert_eq!(r.out, "No rule's program is missing.\n");
        assert_eq!(r.backend.http_count(), 1);
    }

    #[test]
    fn profile_commands_paths_and_bodies() {
        let r = run(&["profile", "list"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0);
        assert_eq!(r.backend.http_calls.borrow()[0].1, "http://127.0.0.1:47719/api/v1/profiles");

        let r = run(&["profile", "use", "Gaming"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].0, HttpMethod::Put);
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/api/v1/profiles/active");
        assert_eq!(calls[0].3.as_deref(), Some("{\n  \"name\": \"Gaming\"\n}"));
        drop(calls);

        let r = run(&["profile", "add", "Work"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].0, HttpMethod::Post);
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/api/v1/profiles");
        assert_eq!(calls[0].3.as_deref(), Some("{\n  \"name\": \"Work\"\n}"));
        drop(calls);

        let r = run(&["profile", "automatic"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/api/v1/profiles/active");
        assert_eq!(calls[0].3.as_deref(), Some("{\n  \"automatic\": true\n}"));
        drop(calls);

        let r = run(
            &["profile", "when", "My Games", "--program", "steam", "--network", "Home WiFi"],
            MockBackend::ok("{}"),
        );
        assert_eq!(r.code, 0);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].0, HttpMethod::Put);
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/api/v1/profiles/My%20Games/triggers");
        assert_eq!(
            calls[0].3.as_deref(),
            Some("{\n  \"programs\": [\n    \"steam\"\n  ],\n  \"networks\": [\n    \"Home WiFi\"\n  ]\n}")
        );
        drop(calls);

        let r = run(
            &["profile", "pc-limit", "Gaming", "--download", "20 Mbps", "--follow-line"],
            MockBackend::ok("{}"),
        );
        assert_eq!(r.code, 0);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].0, HttpMethod::Put);
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/api/v1/profiles/Gaming/pc-limit");
        let body: Value = serde_json::from_str(calls[0].3.as_deref().unwrap()).unwrap();
        assert_eq!(body["downloadBytesPerSecond"], 2_500_000);
        assert_eq!(body["followLine"], true);
        drop(calls);

        let r = run(&["profile", "pc-limit", "Gaming", "--clear"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].0, HttpMethod::Delete);
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/api/v1/profiles/Gaming/pc-limit");
        drop(calls);

        let r = run(&["profile", "delete", "Gaming"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].0, HttpMethod::Delete);
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/api/v1/profiles/Gaming");
        drop(calls);

        let r = run(&["profile", "add"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert!(r.err.contains("give a profile name"));
        let r = run(&["profile", "when", "Gaming"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert!(r.err.contains("give a profile and what switches to it"));
        let r = run(&["profile", "bogus"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert!(r.err.contains("there's no 'profile bogus' command"));
        let r = run(&["profile", "add", "a", "b"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert!(r.err.contains("isn't expected here"));
    }

    #[test]
    fn backup_and_restore_commands() {
        let backup_json = r#"{"version":1,"rules":[{"processName":"steam"}]}"#;
        let r = run(&["backup"], MockBackend::ok(backup_json));
        assert_eq!(r.code, 0);
        assert_eq!(r.backend.http_calls.borrow()[0].1, "http://127.0.0.1:47719/api/v1/backup");
        assert!(r.out.starts_with("{\n  \"version\": 1,"));

        let tmp = std::env::temp_dir().join(format!("onl-cli-backup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let file = tmp.join("setup.json");
        let r = run(&["backup", file.to_str().unwrap()], MockBackend::ok(backup_json));
        assert_eq!(r.code, 0, "{}", r.err);
        assert!(r.out.starts_with("Saved to "), "{}", r.out);
        let written = std::fs::read_to_string(&file).unwrap();
        assert!(written.contains("\"processName\": \"steam\""), "{written}");

        let r = run_with(
            &["restore", "--preview"],
            MockBackend::ok(r#"{"ok":true}"#),
            None,
            DEFAULT_BASE_URL,
            r#"{"version":1}"#,
        );
        assert_eq!(r.code, 0);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].0, HttpMethod::Post);
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/api/v1/restore?preview=True");
        assert_eq!(calls[0].3.as_deref(), Some(r#"{"version":1}"#));
        drop(calls);

        let r = run(&["restore", file.to_str().unwrap()], MockBackend::ok(r#"{"ok":true}"#));
        assert_eq!(r.code, 0);
        assert_eq!(r.backend.http_calls.borrow()[0].1, "http://127.0.0.1:47719/api/v1/restore?preview=False");

        let r = run(&["restore", tmp.join("nope.json").to_str().unwrap(), "--preview"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert!(r.err.contains("there's no file"), "{}", r.err);
        assert_eq!(r.backend.http_count(), 0);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn metered_commands_add_remove_and_current_network() {
        let r = run(&["metered", "list"], MockBackend::ok(r#"{"names":[]}"#));
        assert_eq!(r.code, 0);
        assert_eq!(r.backend.http_calls.borrow()[0].1, "http://127.0.0.1:47719/api/v1/metered-networks");

        let backend = MockBackend::ok("{}").with_routes(|method, url| {
            if url.ends_with("/api/v1/metered-networks") {
                match method {
                    HttpMethod::Get => (200, r#"{"names":["Home"]}"#.to_string()),
                    _ => (200, r#"{"names":["Home","My phone"]}"#.to_string()),
                }
            } else {
                (404, "{}".into())
            }
        });
        let r = run(&["metered", "add", "My phone"], backend);
        assert_eq!(r.code, 0, "{}", r.err);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].0, HttpMethod::Put);
        let body: Value = serde_json::from_str(calls[1].3.as_deref().unwrap()).unwrap();
        assert_eq!(body["names"], serde_json::json!(["Home", "My phone"]));

        // Removal ignores case.
        let backend = MockBackend::ok("{}").with_routes(|method, _| match method {
            HttpMethod::Get => (200, r#"{"names":["Home WiFi","Office"]}"#.to_string()),
            _ => (200, "{}".to_string()),
        });
        let r = run(&["metered", "remove", "HOME WIFI"], backend);
        assert_eq!(r.code, 0);
        let calls = r.backend.http_calls.borrow();
        let body: Value = serde_json::from_str(calls[1].3.as_deref().unwrap()).unwrap();
        assert_eq!(body["names"], serde_json::json!(["Office"]));

        // No name: the connected network.
        let backend = MockBackend::ok("{}").with_routes(|method, url| {
            if url.ends_with("/api/v1/status") {
                (200, r#"{"network":{"networkNames":["Office"]}}"#.to_string())
            } else if method == HttpMethod::Get {
                (200, r#"{"names":[]}"#.to_string())
            } else {
                (200, "{}".to_string())
            }
        });
        let r = run(&["metered", "add"], backend);
        assert_eq!(r.code, 0, "{}", r.err);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls.len(), 3);
        let body: Value = serde_json::from_str(calls[2].3.as_deref().unwrap()).unwrap();
        assert_eq!(body["names"], serde_json::json!(["Office"]));

        let backend = MockBackend::ok(r#"{"network":{"networkNames":[]}}"#);
        let r = run(&["metered", "add"], backend);
        assert_eq!(r.code, 1);
        assert!(r.err.contains("the PC isn't on a network the service can name"), "{}", r.err);

        let r = run(&["metered", "bogus"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert!(r.err.contains("there's no 'metered bogus' command"));
        let r = run(&["metered", "add", "a", "b"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert!(r.err.contains("isn't expected here"));
    }

    #[test]
    fn auto_pause_commands() {
        let r = run(&["auto-pause", "list"], MockBackend::ok(r#"{"enabled":true,"processes":[]}"#));
        assert_eq!(r.code, 0);
        assert_eq!(r.backend.http_calls.borrow()[0].1, "http://127.0.0.1:47719/api/v1/auto-pause");

        let backend = MockBackend::ok("{}").with_routes(|method, _| match method {
            HttpMethod::Get => (200, r#"{"enabled":false,"processes":["VALORANT-Win64-Shipping.exe"]}"#.to_string()),
            _ => (200, "{}".to_string()),
        });
        let r = run(&["auto-pause", "on"], backend);
        assert_eq!(r.code, 0, "{}", r.err);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].0, HttpMethod::Put);
        assert_eq!(calls[1].1, "http://127.0.0.1:47719/api/v1/auto-pause");
        let body: Value = serde_json::from_str(calls[1].3.as_deref().unwrap()).unwrap();
        assert_eq!(body["enabled"], true);
        assert_eq!(body["processes"], serde_json::json!(["VALORANT-Win64-Shipping"]));
        drop(calls);

        let backend = MockBackend::ok("{}").with_routes(|method, _| match method {
            HttpMethod::Get => (200, r#"{"enabled":true,"processes":[]}"#.to_string()),
            _ => (200, "{}".to_string()),
        });
        let r = run(&["auto-pause", "add", "game.exe"], backend);
        assert_eq!(r.code, 0);
        let body: Value = serde_json::from_str(r.backend.http_calls.borrow()[1].3.as_deref().unwrap()).unwrap();
        assert_eq!(body["processes"], serde_json::json!(["game"]));

        let backend = MockBackend::ok("{}").with_routes(|method, _| match method {
            HttpMethod::Get => (200, r#"{"enabled":true,"processes":["game"]}"#.to_string()),
            _ => (200, "{}".to_string()),
        });
        let r = run(&["auto-pause", "remove", "GAME.exe"], backend);
        assert_eq!(r.code, 0);
        let body: Value = serde_json::from_str(r.backend.http_calls.borrow()[1].3.as_deref().unwrap()).unwrap();
        assert_eq!(body["processes"], serde_json::json!([]));

        let r = run(&["auto-pause", "remove"], MockBackend::ok(r#"{"enabled":true,"processes":[]}"#));
        assert_eq!(r.code, 1);
        assert_eq!(r.err, "Error: give a process name to remove.\n");

        let r = run(&["auto-pause", "list", "extra"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert!(r.err.contains("isn't expected here"));

        let r = run(&["auto-pause", "set", "ok,bad*name"], MockBackend::ok(r#"{"enabled":true,"processes":[]}"#));
        assert_eq!(r.code, 1);
        assert!(r.err.contains("'bad*name' can't be a process name"));
        assert_eq!(r.backend.http_count(), 1);
    }

    #[test]
    fn virustotal_key_over_pipe_and_api_key_argument_refused() {
        let backend = MockBackend::ok("{}").with_pipe(|cmd| {
            assert_eq!(cmd, r#"SET_VIRUSTOTAL_KEY {"key":"vt-key-0123456789abcdef"}"#);
            Ok((true, r#"{"ok":true,"message":"Saved the VirusTotal key."}"#.to_string()))
        });
        let r = run_with(
            &["virustotal-key", "set"],
            backend,
            None,
            DEFAULT_BASE_URL,
            "vt-key-0123456789abcdef\n",
        );
        assert_eq!(r.code, 0);
        assert_eq!(r.out, "Saved the VirusTotal key.\n");
        assert_eq!(r.backend.http_count(), 0);

        let backend = MockBackend::ok("{}").with_pipe(|cmd| {
            assert_eq!(cmd, "CLEAR_API_KEY");
            Ok((true, r#"{"message":"Removed the saved API key."}"#.to_string()))
        });
        let r = run_with(&["api-key", "clear"], backend, None, DEFAULT_BASE_URL, "");
        assert_eq!(r.code, 0);
        assert_eq!(r.out, "Removed the saved API key.\n");

        // A key on the command line is refused and not echoed.
        let backend = MockBackend::ok("{}").with_pipe(|_| panic!("nothing should be sent"));
        let r = run_with(&["api-key", "set", "super-secret-key"], backend, None, DEFAULT_BASE_URL, "");
        assert_eq!(r.code, 1);
        assert!(r.err.contains("a key isn't taken on the command line"), "{}", r.err);
        assert!(!r.err.contains("super-secret-key"), "{}", r.err);
        assert!(r.backend.pipe_calls.borrow().is_empty());
    }

    #[test]
    fn connections_close_tcp_only_and_tolerates_already_closed() {
        let backend = MockBackend::ok("{}").with_routes(|method, url| {
            if method == HttpMethod::Get && url.contains("/api/v1/connections/open?pid=42") {
                return (
                    200,
                    r#"[
                        {"protocol":"Tcp","localPort":443,"remotePort":5000,"processId":42},
                        {"protocol":"Udp","localPort":443,"remotePort":5000,"processId":42},
                        {"protocol":"Tcp","localPort":8080,"remotePort":5001,"processId":42}
                    ]"#
                    .to_string(),
                );
            }
            if method == HttpMethod::Post && url.ends_with("/api/v1/connections/close") {
                return (200, r#"{"ok":true}"#.to_string());
            }
            (404, "{}".into())
        });
        let r = run(&["connections", "close", "--pid", "42"], backend);
        assert_eq!(r.code, 0, "{}", r.err);
        assert_eq!(r.out, "Closed 2.\n");
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[1].0, HttpMethod::Post);
        assert!(calls[1].3.as_deref().unwrap().contains("\"localPort\": 443"));
        assert!(calls[2].3.as_deref().unwrap().contains("\"localPort\": 8080"));

        // Only one local port asked for.
        let backend = MockBackend::ok("{}").with_routes(|method, url| {
            if method == HttpMethod::Get {
                (200, r#"[{"protocol":"Tcp","localPort":443},{"protocol":"Tcp","localPort":8080}]"#.to_string())
            } else if url.ends_with("/api/v1/connections/close") {
                (400, r#"{"error":"that connection isn't open any more"}"#.to_string())
            } else {
                (404, "{}".into())
            }
        });
        let r = run(&["connections", "close", "--pid", "42", "--local-port", "443"], backend);
        assert_eq!(r.code, 0, "{}", r.err);
        assert_eq!(r.out, "Closed 1.\n");

        // Any other refusal stops and prints the answer.
        let backend = MockBackend::ok("{}").with_routes(|method, _| {
            if method == HttpMethod::Get {
                (200, r#"[{"protocol":"Tcp","localPort":443}]"#.to_string())
            } else {
                (500, r#"{"error":"close failed"}"#.to_string())
            }
        });
        let r = run(&["connections", "close", "--pid", "42"], backend);
        assert_eq!(r.code, 1);
        assert!(r.out.contains("close failed"), "{}", r.out);

        let backend = MockBackend::ok("{}").with_routes(|method, _| match method {
            HttpMethod::Get => (200, r#"[{"protocol":"Udp","localPort":53}]"#.to_string()),
            _ => (200, "{}".to_string()),
        });
        let r = run(&["connections", "close", "--pid", "42"], backend);
        assert_eq!(r.code, 0);
        assert_eq!(r.out, "No open TCP connections to close.\n");
        assert_eq!(r.backend.http_count(), 1);

        let r = run(&["connections", "close"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert_eq!(r.err, "Error: say whose connections with --pid <id>\n");
        let r = run(&["connections", "close", "--pid", "42", "--local-port", "x"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert_eq!(r.err, "Error: --local-port value 'x' is not a port\n");
        assert_eq!(r.backend.http_count(), 0);
    }

    #[test]
    fn ask_metered_history_retention_and_pause_for() {
        let r = run(&["ask", "metered", "on"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].0, HttpMethod::Put);
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/api/v1/ask");
        let body: Value = serde_json::from_str(calls[0].3.as_deref().unwrap()).unwrap();
        assert_eq!(body["askWhenMetered"], true);
        drop(calls);

        let r = run(&["ask", "metered", "maybe"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert_eq!(r.err, "Error: say on or off, like `onl ask metered on`.\n");

        let r = run(&["history"], MockBackend::ok(r#"{"hourlyDays":90,"dailyDays":90}"#));
        assert_eq!(r.code, 0);
        assert_eq!(r.backend.http_calls.borrow()[0].1, "http://127.0.0.1:47719/api/v1/history");
        assert_eq!(r.out, "{\n  \"hourlyDays\": 90,\n  \"dailyDays\": 90\n}\n");

        let reply = r#"{"hourlyDays":60,"dailyDays":0,"nextCleanupAt":"2030-01-01T03:00:00Z","previous":{"hourlyDays":90,"dailyDays":90}}"#;
        let r = run(&["history", "set", "--hourly", "60", "--daily", "keep"], MockBackend::ok(reply));
        assert_eq!(r.code, 0, "{}", r.err);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].0, HttpMethod::Put);
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/api/v1/history");
        assert_eq!(calls[0].3.as_deref(), Some("{\n  \"hourlyDays\": 60,\n  \"dailyDays\": 0\n}"));
        drop(calls);
        assert!(r.err.contains("The next cleanup, after "), "{}", r.err);
        assert!(r.err.contains("removes hourly history older than 60 days"), "{}", r.err);
        assert!(r.err.contains("`onl history set --hourly 90`"), "{}", r.err);

        let r = run(&["history", "--keep-hourly", "120"], MockBackend::ok(r#"{"hourlyDays":120,"dailyDays":90}"#));
        assert_eq!(r.code, 0);
        assert_eq!(r.backend.http_calls.borrow()[0].3.as_deref(), Some("{\n  \"hourlyDays\": 120\n}"));

        let r = run(&["history", "set", "--hourly", "5"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert_eq!(r.err, "Error: Hourly history is kept for 30 to 365 days, not 5.\n");
        let r = run(&["history", "bogus"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert!(r.err.contains("there's no 'history bogus' command"));

        let r = run(
            &["pause", "--for", "15m"],
            MockBackend::ok(r#"{"paused":true,"stayPaused":false,"driverLoadedReason":null}"#),
        );
        assert_eq!(r.code, 0, "{}", r.err);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].0, HttpMethod::Post);
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/api/v1/engine/pause?stay=false&forSeconds=900");
        drop(calls);

        let r = run(&["pause", "--for", "soon"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert!(r.err.contains("--for value 'soon' isn't valid"), "{}", r.err);
        assert_eq!(r.backend.http_count(), 0);
        let r = run(&["pause", "--bogus"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert!(r.err.contains("there's no --bogus option here"));
    }

    #[test]
    fn pc_limit_suggest_profile_note_and_check() {
        let r = run(&["pc-limit", "suggest"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0);
        assert_eq!(r.backend.http_calls.borrow()[0].1, "http://127.0.0.1:47719/api/v1/pc-limit/suggestion");

        let backend = MockBackend::ok("{}").with_routes(|_, url| {
            if url.ends_with("/api/v1/profiles") {
                (
                    200,
                    r#"{"activeProfile":"Gaming","profiles":[{"name":"Gaming","isActive":true,"pcLimit":{"downloadBytesPerSecond":100}}]}"#
                        .to_string(),
                )
            } else {
                (200, r#"{"downloadBytesPerSecond":0,"uploadBytesPerSecond":0,"includeLan":false}"#.to_string())
            }
        });
        let r = run(&["pc-limit"], backend);
        assert_eq!(r.code, 0);
        assert_eq!(
            r.err,
            "Note: the profile Gaming is active and has its own whole-PC limit, so this one waits until another profile takes over. `onl profile list` shows it.\n"
        );

        let r = run_with(
            &["pc-limit", "check"],
            MockBackend::ok("{}"),
            Some("k"),
            "http://192.168.1.10:47719",
            "",
        );
        assert_eq!(r.code, 1);
        assert!(r.err.contains("measures the PC it runs on"), "{}", r.err);
        assert_eq!(r.backend.http_count(), 0);
    }

    #[test]
    fn diagnose_cli_prints_cautions_and_redacts_accounts_and_notes() {
        let tmp = std::env::temp_dir().join(format!("onl-cli-diag131-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let zip_path = tmp.join("out.zip");
        let backend = MockBackend::ok("{}")
            .with_routes(|_, url| {
                if url.ends_with("/api/v1/status") {
                    (
                        200,
                        r#"{"running":true,"virusTotalKeyInEnvironment":true,"virusTotalKeySaved":false}"#.to_string(),
                    )
                } else if url.ends_with("/api/v1/rules") {
                    (
                        200,
                        r#"[{"processName":"game","processPath":"D:\\\\Profiles\\\\Dana.OFFICE\\\\game.exe","note":"my private note","action":"Limit"}]"#
                            .to_string(),
                    )
                } else {
                    (200, "{}".to_string())
                }
            })
            .with_running_services("SERVICE_NAME: KNDBWM\nSTATE : 4 RUNNING\n")
            .with_service_config("SERVICE_NAME: OpenNetLimit\n        BINARY_PATH_NAME   : C:\\Apps\\OpenNetLimit\\OpenNetLimit.Service.exe\n")
            .with_accounts(vec![
                diagnose::LocalAccount {
                    name: Some("OFFICE\\Dana".into()),
                    profile_folder: None,
                },
                diagnose::LocalAccount {
                    name: None,
                    profile_folder: Some("Dana.OFFICE".into()),
                },
            ])
            .with_driver_events(vec![diagnose::DriverBlockEvent {
                time_utc: "2026-12-23T06:29:12.000Z".into(),
                event_id: 3077,
                policy_name: Some("Windows Driver Policy".into()),
                policy_id: Some("{8F9CB695-5D48-48D6-A329-7202B44607E3}".into()),
                file_path: Some(r"\Device\HarddiskVolume3\Apps\OpenNetLimit\WinDivert64.sys".into()),
                ours: None,
            }]);
        let r = run_with(
            &["diagnose", "--include-apps", "-o", zip_path.to_str().unwrap()],
            backend,
            Some("k"),
            DEFAULT_BASE_URL,
            "",
        );
        assert_eq!(r.code, 0, "{}", r.err);
        assert!(r.err.contains("Warning: Killer networking is running on this PC."), "{}", r.err);
        assert!(r.err.contains("Warning: every account on this PC can read the VirusTotal key in OPENNETLIMIT_VIRUSTOTAL_API_KEY."), "{}", r.err);
        assert!(r.err.contains("Save the key with `onl virustotal-key set`"), "{}", r.err);
        assert!(!r.err.contains("Dana"), "{}", r.err);
        let entries = zip::read_stored_zip(&std::fs::read(&zip_path).unwrap()).unwrap();
        let get = |name: &str| entries.iter().find(|(n, _)| n == name).map(|(_, d)| String::from_utf8_lossy(d).into_owned());
        let environment = get("environment.txt").unwrap();
        assert!(environment.contains("Other traffic shapers: Killer networking"), "{environment}");
        assert!(environment.contains("WinDivert driver policy mode: blocking"), "{environment}");
        let blocks = get("driver-block-events.txt").unwrap();
        assert!(blocks.contains("event 3077  WinDivert64.sys blocked"), "{blocks}");
        assert!(blocks.contains("file: OpenNetLimit-RS's"), "{blocks}");
        let rules = get("rules.json").unwrap();
        assert!(!rules.contains("Dana"), "{rules}");
        assert!(rules.contains("<user>"), "{rules}");
        assert!(rules.contains("[OMITTED]"), "{rules}");
        assert!(!rules.contains("my private note"), "{rules}");
        let manifest: Value = serde_json::from_str(&get("manifest.json").unwrap()).unwrap();
        assert_eq!(manifest["cautions"].as_array().unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn data_and_update_usage_errors() {
        let r = run(&["data", "bogus"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert_eq!(r.err, "Usage: onl data remove\n");
        let r = run(&["update", "maybe"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert_eq!(r.err, "Usage: onl update [install]\n");
        let r = run(&["update", "install", "extra"], MockBackend::ok("{}"));
        assert_eq!(r.code, 1);
        assert_eq!(r.err, "Usage: onl update [install]\n");
    }

    #[test]
    fn connections_history_and_hosts_build_their_queries() {
        let r = run(
            &[
                "connections", "history", "--days", "3", "--limit", "10", "--process", "my app",
                "--host", "example.com", "--action", "Blocked",
            ],
            MockBackend::ok("[]"),
        );
        assert_eq!(r.code, 0, "{}", r.err);
        assert_eq!(
            r.backend.http_calls.borrow()[0].1,
            "http://127.0.0.1:47719/api/v1/connections/history?days=3&limit=10&process=my%20app&host=example.com&action=Blocked"
        );
        let r = run(&["connections", "history"], MockBackend::ok("[]"));
        assert_eq!(r.code, 0, "{}", r.err);
        assert_eq!(
            r.backend.http_calls.borrow()[0].1,
            "http://127.0.0.1:47719/api/v1/connections/history"
        );
        let r = run(&["hosts", "--days", "14", "--limit", "5"], MockBackend::ok("[]"));
        assert_eq!(r.code, 0, "{}", r.err);
        assert_eq!(
            r.backend.http_calls.borrow()[0].1,
            "http://127.0.0.1:47719/api/v1/hosts?days=14&limit=5"
        );
        for args in [
            vec!["hosts", "--days", "0"],
            vec!["hosts", "--limit", "x"],
            vec!["connections", "history", "--limit", "0"],
            vec!["connections", "history", "--days", "x"],
        ] {
            let r = run(&args, MockBackend::ok("[]"));
            assert_eq!(r.code, 1, "{args:?}");
            assert!(r.err.contains("whole number above 0"), "{args:?}: {}", r.err);
            assert_eq!(r.backend.http_count(), 0, "{args:?}");
        }
    }

    #[test]
    fn ip_names_commands_validate_and_build_the_change_body() {
        let r = run(&["ip-names", "list"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0, "{}", r.err);
        assert_eq!(
            r.backend.http_calls.borrow()[0].1,
            "http://127.0.0.1:47719/api/v1/ip-names"
        );
        let r = run(&["ip-names"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0, "{}", r.err);

        let r = run(&["ip-names", "set", "192.168.1.10", "Home", "server"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0, "{}", r.err);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].0, HttpMethod::Put);
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/api/v1/ip-names");
        let body: Value = serde_json::from_str(calls[0].3.as_deref().unwrap()).unwrap();
        assert_eq!(body["ip"], "192.168.1.10");
        assert_eq!(body["name"], "Home server");

        let r = run(&["ip-names", "set", "2001:0DB8::0010", "NAS"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0, "{}", r.err);
        let body: Value = serde_json::from_str(r.backend.http_calls.borrow()[0].3.as_deref().unwrap()).unwrap();
        assert_eq!(body["ip"], "2001:db8::10");

        let r = run(&["ip-names", "remove", "192.168.1.10"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0, "{}", r.err);
        let body: Value = serde_json::from_str(r.backend.http_calls.borrow()[0].3.as_deref().unwrap()).unwrap();
        assert_eq!(body["ip"], "192.168.1.10");
        assert_eq!(body["name"], "");

        for (args, expected) in [
            (vec!["ip-names", "set", "router.local", "Router"], "Enter one IPv4 or IPv6 address"),
            (vec!["ip-names", "set", "192.168.1.10", "  "], "Enter a name"),
            (vec!["ip-names", "set", "192.168.1.10"], "ip-names set <ip> <name...>"),
            (vec!["ip-names", "remove", "192.168.1.10:443"], "Enter one IPv4 or IPv6 address"),
            (vec!["ip-names", "remove"], "ip-names remove <ip>"),
            (vec!["ip-names", "list", "extra"], "Usage: onl ip-names"),
        ] {
            let r = run(&args, MockBackend::ok("{}"));
            assert_eq!(r.code, 1, "{args:?}");
            assert!(r.err.contains(expected), "{args:?}: {}", r.err);
            assert_eq!(r.backend.http_count(), 0, "{args:?}");
        }
    }

    #[test]
    fn url_log_commands_build_queries_and_validate_direction() {
        let r = run(&["urls"], MockBackend::ok(r#"{"enabled":false,"entries":[]}"#));
        assert_eq!(r.code, 0, "{}", r.err);
        assert_eq!(r.backend.http_calls.borrow()[0].1, "http://127.0.0.1:47719/api/v1/url-log");
        let r = run(
            &["urls", "--days", "3", "--limit", "25", "--direction", "in", "--process", "my app", "--search", "example q"],
            MockBackend::ok("{}"),
        );
        assert_eq!(r.code, 0, "{}", r.err);
        assert_eq!(
            r.backend.http_calls.borrow()[0].1,
            "http://127.0.0.1:47719/api/v1/url-log?days=3&limit=25&direction=in&process=my%20app&search=example%20q"
        );
        let r = run(&["urls", "on"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0, "{}", r.err);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].0, HttpMethod::Put);
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/api/v1/url-log");
        let body: Value = serde_json::from_str(calls[0].3.as_deref().unwrap()).unwrap();
        assert_eq!(body["urlLogging"], true);
        let r = run(&["urls", "off"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0, "{}", r.err);
        let body: Value = serde_json::from_str(r.backend.http_calls.borrow()[0].3.as_deref().unwrap()).unwrap();
        assert_eq!(body["urlLogging"], false);
        let r = run(&["urls", "clear"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0, "{}", r.err);
        assert_eq!(r.backend.http_calls.borrow()[0].0, HttpMethod::Delete);

        for (args, expected) in [
            (vec!["urls", "--days", "0"], "whole number above 0"),
            (vec!["urls", "--limit", "x"], "whole number above 0"),
            (vec!["urls", "--direction", "sideways"], "--direction takes in or out"),
            (vec!["urls", "on", "extra"], "isn't expected here"),
        ] {
            let r = run(&args, MockBackend::ok("{}"));
            assert_eq!(r.code, 1, "{args:?}");
            assert!(r.err.to_lowercase().contains(&expected.to_lowercase()), "{args:?}: {}", r.err);
            assert_eq!(r.backend.http_count(), 0, "{args:?}");
        }
    }

    #[test]
    fn quality_set_validates_target_and_builds_the_change_body() {
        let r = run(
            &["quality", "set", "--ping", "on", "--target", " 8.8.4.4 ", "--speedtest", "6h", "--speedtest-url", "https://speed.example.com/"],
            MockBackend::ok("{}"),
        );
        assert_eq!(r.code, 0, "{}", r.err);
        let calls = r.backend.http_calls.borrow();
        assert_eq!(calls[0].1, "http://127.0.0.1:47719/api/v1/quality");
        let body: Value = serde_json::from_str(calls[0].3.as_deref().unwrap()).unwrap();
        assert_eq!(body["latencyMonitoring"], true);
        assert_eq!(body["pingTarget"], "8.8.4.4");
        assert_eq!(body["speedTestSchedule"], "every6Hours");
        assert_eq!(body["speedTestBaseUrl"], "https://speed.example.com");

        let r = run(&["quality", "set", "--target", "auto", "--speedtest-url", "default"], MockBackend::ok("{}"));
        assert_eq!(r.code, 0, "{}", r.err);
        let body: Value = serde_json::from_str(r.backend.http_calls.borrow()[0].3.as_deref().unwrap()).unwrap();
        assert_eq!(body["pingTarget"], "");
        assert_eq!(body["speedTestBaseUrl"], "");

        for (args, expected) in [
            (vec!["quality", "set", "--target", "google.com"], "Enter one IP address"),
            (vec!["quality", "set", "--target", "8.8.8.8:53"], "Enter one IP address"),
            (vec!["quality", "set", "--speedtest-url", "ftp://x"], "http:// or https://"),
            (vec!["quality", "set"], "give at least one"),
            (vec!["quality", "set", "--ping", "maybe"], "--ping takes on or off"),
            (vec!["quality", "set", "--speedtest", "hourly"], "off, 6h or daily"),
        ] {
            let r = run(&args, MockBackend::ok("{}"));
            assert_eq!(r.code, 1, "{args:?}");
            assert!(r.err.contains(expected), "{args:?}: {}", r.err);
            assert_eq!(r.backend.http_count(), 0, "{args:?}");
        }
    }

    #[test]
    fn speed_test_result_summary_lists_rates_ping_and_errors() {
        let ok = serde_json::json!({
            "downloadBytesPerSecond": 12_500_000,
            "uploadBytesPerSecond": 2_500_000,
            "pingMs": 12,
            "jitterMs": 2,
            "server": "https://speed.cloudflare.com",
            "error": null
        });
        let (lines, error) = speed_test_summary(&ok);
        assert_eq!(error, None);
        assert_eq!(lines[0], "Server: https://speed.cloudflare.com, ping 12 ms (jitter 2 ms)");
        assert_eq!(lines[1], "Download: 100.0 Mbps (11.92 MB/s)");
        assert_eq!(lines[2], "Upload: 20.0 Mbps (2.38 MB/s)");

        let failed = serde_json::json!({"server": "x", "error": "Download failed: offline"});
        let (_, error) = speed_test_summary(&failed);
        assert_eq!(error.as_deref(), Some("Download failed: offline"));
    }

    #[test]
    fn plain_commands_reject_extra_arguments_and_unknown_options() {
        for args in [
            vec!["status", "extra"],
            vec!["rules", "list", "--x"],
            vec!["ask", "on", "extra"],
            vec!["pc-limit", "off", "--download", "1"],
            vec!["resume", "--x"],
            vec!["history", "show", "extra"],
        ] {
            let r = run(&args, MockBackend::ok("{}"));
            assert_eq!(r.code, 1, "{args:?}");
            assert!(!r.err.is_empty(), "{args:?}");
            assert_eq!(r.out, "", "{args:?}");
            assert_eq!(r.backend.http_count(), 0, "{args:?}");
        }
    }
}
