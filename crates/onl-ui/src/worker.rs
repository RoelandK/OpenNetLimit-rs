//! Background backend thread: owns the pipe client (or the built-in demo service), runs the
//! polling commands and executes UI jobs, reporting everything back over an mpsc channel.

use crate::actions::{self, LimitOutcome};
use crate::demo::DemoService;
use crate::engine_pause::{self, EngineNotice};
use crate::history::{self, HistoryEntry};
use crate::localization::{text, Lang};
use crate::pipe_client::{is_rule_not_found, PipeClient};
use crate::process_view::RowOverride;
use crate::rules_view::{alert_name, parse_import, target_of, Msg, QuotaState};
use crate::settings;
use crate::sink::CommandSink;
use crate::update_install::{
    self, UpdateInstallOutcome, UpdateInstallProgress,
};
use onl_core::ipc::DiagnosticInfo;
use onl_core::models::*;
use onl_core::update_checker::Version;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};

/// The channel the UI uses to send work to the backend thread.
#[derive(Debug)]
pub struct WorkerHandle {
    pub tx: Sender<Job>,
    pub rx: Receiver<Event>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Connecting,
    Service,
    /// The pipe isn't available: the window runs on built-in sample data. `forced` when the user
    /// chose demo mode in Settings rather than the service being unreachable.
    Demo { forced: bool },
}

#[derive(Clone, Debug)]
pub struct BackendInfo {
    pub mode: Mode,
    /// Why the service isn't in use ("Service not running", or the pipe error).
    pub detail: Option<String>,
}

impl BackendInfo {
    pub fn connecting() -> Self {
        Self { mode: Mode::Connecting, detail: None }
    }
    pub fn is_demo(&self) -> bool {
        matches!(self.mode, Mode::Demo { .. })
    }
    pub fn demo_forced(&self) -> bool {
        matches!(self.mode, Mode::Demo { forced: true })
    }
}

#[derive(Clone, Debug, Default)]
pub struct PollRequest {
    pub poll_no: u64,
    pub expanded_pids: Vec<u32>,
    pub include_quotas: bool,
}

#[derive(Clone, Debug, Default)]
pub struct PollData {
    pub poll_no: u64,
    pub from_demo: bool,
    pub status: Option<DiagnosticInfo>,
    pub snapshot: Option<TrafficSnapshot>,
    pub pc_limit_reply: Option<String>,
    pub ask: Option<AskStatus>,
    pub alerts: Option<Vec<BandwidthAlertEvent>>,
    pub quotas: Option<Vec<QuotaState>>,
    pub connections: Vec<(u32, Vec<OpenConnection>)>,
}

#[derive(Clone, Debug)]
pub struct HistoryRequest {
    pub id: u64,
    pub span: history::HistorySpan,
    pub process: String,
}

#[derive(Clone, Debug)]
pub struct HistoryData {
    pub id: u64,
    pub span: history::HistorySpan,
    pub entries: Option<Vec<HistoryEntry>>,
    pub top: Option<Vec<history::TopEntry>>,
    pub process_names: Option<Vec<String>>,
    pub error: Option<Msg>,
}

#[derive(Clone, Debug)]
pub struct RulesData {
    pub rules: Vec<BandwidthRule>,
    pub quotas: Vec<QuotaState>,
    pub alerts: Vec<BandwidthAlertRule>,
    pub rules_loaded: bool,
    pub alerts_loaded: bool,
    /// Something that didn't load (shown on the message line).
    pub error: Option<Msg>,
}

#[derive(Clone, Debug)]
pub enum Job {
    SetLang(Lang),
    /// Try to reach the service now (used at startup and the reconnect timer).
    Connect,
    /// Turn demo mode on or off. Turning it off tries the service again.
    SetDemo(bool),
    Poll(PollRequest),
    History(HistoryRequest),
    ConnectionLog { id: u64, days: i32 },
    HostHistory { id: u64, days: i32 },
    QualityRead,
    QualitySave { change: QualitySettingsChange },
    SpeedTestStart,
    LatencyHistory { id: u64, hours: i32 },
    NewAppAlertsRead,
    NewAppAlertsSave { enabled: bool },
    IpNamesRead,
    IpNamesSet { ip: String, name: String },
    UrlLogRead { id: u64 },
    UrlLogSettingsSave { enabled: bool },
    UrlLogClear,
    Ports,
    HistoryRetentionRead { id: u64 },
    SaveHistoryRetention { id: u64, change: HistoryRetentionChange },
    RulesRefresh,
    SaveRule { rule: BandwidthRule, is_new: bool },
    ToggleRule { rule: BandwidthRule, enabled: bool, target: String },
    DeleteRule { rule: BandwidthRule },
    Undo { command: String, target: String, is_alert: bool },
    SaveAlert { alert: BandwidthAlertRule, is_new: bool },
    DeleteAlert { alert: BandwidthAlertRule, name: String },
    ImportRules { text: String, file_name: String },
    ExportRules { path: PathBuf },
    ExportRulesText,
    AppSetLimit { pid: u32, process_name: String, process_path: Option<String>, service_name: Option<String>, down: i64, up: i64 },
    AppClearLimit { pid: u32, process_name: String, process_path: Option<String> },
    AppBlock { pid: u32, process_name: String, process_path: Option<String> },
    AppUnblock { pid: u32, process_name: String, process_path: Option<String> },
    AppSetPriority { pid: u32, process_name: String, process_path: Option<String>, priority: TrafficPriority },
    AppRemoveAll { pid: u32, process_name: String, process_path: Option<String>, services: Option<Vec<String>> },
    ToggleAskMode(bool),
    AnswerAsk(AskAnswer),
    ChangePcLimit(WholePcLimitChange),
    Pause { stay: bool },
    Resume,
    Diagnose,
    UpdateCheck,
    Shutdown,
    ProfilesRefresh,
    ProfileCommands { commands: Vec<String>, toast: Option<Msg> },
    ManagementRefresh,
    SaveAutoPause(AutoPauseConfig),
    SaveMetered(MeteredNetworks),
    Backup { path: PathBuf },
    PreviewRestore { path: PathBuf },
    Restore { path: PathBuf },
    UpdateReleaseNotes,
    UpdateInstall { version: Version },
}

#[derive(Clone, Debug)]
pub enum Event {
    Backend(BackendInfo),
    Poll(PollData),
    History(HistoryData),
    ConnectionLog { id: u64, entries: Option<Vec<crate::connection_log::ConnectionLogEntry>> },
    HostHistory {
        id: u64,
        rows: Option<Vec<onl_core::models::HostUsageEntry>>,
        error: Option<String>,
    },
    Quality { status: Option<QualityStatus>, error: Option<String> },
    QualitySaved { reply: Option<String> },
    SpeedTestStarted { reply: Option<String> },
    LatencyHistory {
        id: u64,
        buckets: Option<Vec<LatencyBucket>>,
        error: Option<String>,
    },
    NewAppAlerts { status: Option<NewAppAlertsStatus>, error: Option<String> },
    NewAppAlertsSaved { reply: Option<String> },
    IpNames { status: Option<IpNamesStatus>, error: Option<String> },
    IpNamesSaved { reply: Option<String> },
    UrlLog { id: u64, status: Option<UrlLogStatus>, error: Option<String> },
    UrlLogSettingsSaved { reply: Option<String> },
    UrlLogCleared { reply: Option<String> },
    Ports { rows: Option<Vec<crate::port_lookup::PortRow>>, error: Option<String> },
    HistoryRetentionRead { id: u64, reply: Option<String> },
    HistoryRetentionSaved { id: u64, reply: Option<String> },
    Rules(RulesData),
    /// A one-line message for the rules/alerts card (already resolved in the language at the time).
    Message { msg: Msg, is_error: bool },
    /// A rule/alert change went through or was refused; refresh the lists when `reload` is set.
    RulesChanged { msg: Msg, is_error: bool, reload: bool },
    AppOutcome { outcome: LimitOutcome, row: Option<RowOverride> },
    Ask(AskStatus),
    AskAnswerError { error: Option<Msg> },
    PcLimit { sent: WholePcLimit, reply: Option<String> },
    Engine { notice: EngineNotice, status: Option<DiagnosticInfo> },
    Diagnostics { message: Msg, detail: Option<String>, is_error: bool },
    UpdateChecked { result: Result<Option<String>, String> },
    /// The exported rules JSON for the "view as text" dialog.
    RulesText { text: Option<String>, error: Option<Msg> },
    Profiles { result: Result<ProfilesSnapshot, String> },
    ProfileCommandDone { result: Result<ProfilesSnapshot, String>, toast: Option<Msg> },
    Management {
        auto_pause: Option<AutoPauseConfig>,
        auto_pause_error: Option<String>,
        metered: Option<MeteredNetworks>,
        metered_error: Option<String>,
    },
    AutoPauseSaved { result: Result<AutoPauseConfig, String> },
    MeteredSaved { result: Result<MeteredNetworks, String> },
    BackupSaved { result: Result<String, Msg> },
    RestorePreview { path: PathBuf, file_name: String, result: Result<RestoreResult, Msg> },
    RestoreDone { file_name: String, result: Result<RestoreResult, Msg>, before_backup: Option<String> },
    UpdateReleaseNotes { result: Result<update_install::ReleaseNotes, String> },
    UpdateInstallProgress { progress: UpdateInstallProgress },
    UpdateInstallDone { outcome: UpdateInstallOutcome },
}

/// Spawns the backend thread.
pub fn spawn() -> WorkerHandle {
    let (job_tx, job_rx) = mpsc::channel::<Job>();
    let (event_tx, event_rx) = mpsc::channel::<Event>();
    let _ = std::thread::Builder::new()
        .name("onl-ui-backend".into())
        .spawn(move || {
            let mut worker = Worker::new(event_tx);
            worker.run(job_rx);
        });
    WorkerHandle { tx: job_tx, rx: event_rx }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Backend {
    Pipe,
    Demo,
}

struct Worker {
    events: Sender<Event>,
    pipe: PipeClient,
    demo: DemoService,
    backend: Backend,
    mode: Mode,
    detail: Option<String>,
    forced_demo: bool,
    lang: Lang,
    last_status: Option<DiagnosticInfo>,
    last_backend: Option<(Mode, Option<String>)>,
    poll_counter: u64,
    stop_shown: bool,
    last_auto_paused: Option<String>,
    ask_mode_cache: bool,
    cached_pc_limit: WholePcLimit,
}

/// Routes commands from the pure action functions through the worker's current backend.
struct Adapter<'a> {
    worker: &'a mut Worker,
}

impl CommandSink for Adapter<'_> {
    fn send(&mut self, command: &str) -> Option<String> {
        self.worker.command(command)
    }
}

impl Worker {
    fn new(events: Sender<Event>) -> Self {
        let forced = settings::settings_file("demo-mode").exists();
        Self {
            events,
            pipe: PipeClient::new(),
            demo: DemoService::new(),
            backend: if forced { Backend::Demo } else { Backend::Pipe },
            mode: if forced { Mode::Demo { forced: true } } else { Mode::Connecting },
            detail: None,
            forced_demo: forced,
            lang: Lang::En,
            last_status: None,
            last_backend: None,
            poll_counter: 0,
            stop_shown: false,
            last_auto_paused: None,
            ask_mode_cache: false,
            cached_pc_limit: WholePcLimit::OFF,
        }
    }

    fn emit(&self, event: Event) {
        let _ = self.events.send(event);
    }

    fn emit_backend(&mut self, force: bool) {
        let info = BackendInfo { mode: self.mode, detail: self.detail.clone() };
        let key = (info.mode, info.detail.clone());
        if force || self.last_backend.as_ref() != Some(&key) {
            self.last_backend = Some(key);
            self.emit(Event::Backend(info));
        }
    }

    fn run(&mut self, rx: Receiver<Job>) {
        self.emit_backend(true);
        while let Ok(job) = rx.recv() {
            if matches!(job, Job::Shutdown) {
                break;
            }
            self.handle(job);
            // Drain anything else already queued so bursts stay responsive.
            while let Ok(next) = rx.try_recv() {
                if matches!(next, Job::Shutdown) {
                    return;
                }
                self.handle(next);
            }
        }
        self.pipe.disconnect();
    }

    // ----- backend selection -------------------------------------------------------------

    /// Tries the pipe once and switches to demo mode when it can't be reached.
    fn connect_pipe_or_fallback(&mut self, timeout_ms: u32) -> bool {
        if self.pipe.is_connected() {
            return true;
        }
        match self.pipe.connect(timeout_ms) {
            Ok(()) => {
                self.backend = Backend::Pipe;
                self.mode = Mode::Service;
                self.detail = None;
                self.emit_backend(false);
                true
            }
            Err(message) => {
                self.switch_to_demo(false, Some(message));
                false
            }
        }
    }

    fn switch_to_demo(&mut self, forced: bool, detail: Option<String>) {
        self.pipe.disconnect();
        self.backend = Backend::Demo;
        self.mode = Mode::Demo { forced };
        self.detail = detail;
        self.emit_backend(false);
    }

    /// Makes sure a backend is ready for a poll. While on automatic demo mode the pipe is retried
    /// now and then so the window moves back to the real service when it starts.
    fn ensure_backend_for_poll(&mut self) {
        match self.backend {
            Backend::Pipe => {
                if !self.pipe.is_connected() && !self.connect_pipe_or_fallback(800) {
                    // Now on demo mode; the poll continues against the sample data.
                }
            }
            Backend::Demo => {
                if !self.forced_demo && self.poll_counter % 5 == 4 {
                    if self.pipe.connect(120).is_ok() {
                        self.backend = Backend::Pipe;
                        self.mode = Mode::Service;
                        self.detail = None;
                        self.emit_backend(false);
                    }
                }
            }
        }
    }

    /// Sends one command to the current backend. A pipe failure drops to automatic demo mode.
    fn command(&mut self, line: &str) -> Option<String> {
        match self.backend {
            Backend::Pipe => {
                if !self.pipe.is_connected() {
                    if !self.connect_pipe_or_fallback(800) {
                        return self.demo.send(line);
                    }
                }
                let reply = self.pipe.send_command(line);
                if reply.is_none() {
                    let message = self.pipe.last_error().unwrap_or("Service not running").to_string();
                    self.switch_to_demo(false, Some(message));
                    return self.demo.send(line);
                }
                reply
            }
            Backend::Demo => self.demo.send(line),
        }
    }

    fn command_with_retry(&mut self, line: &str) -> Option<String> {
        match self.backend {
            Backend::Pipe if !self.pipe.is_connected() => {
                if !self.connect_pipe_or_fallback(800) {
                    return self.demo.send(line);
                }
                self.command(line)
            }
            _ => self.command(line),
        }
    }

    // ----- jobs --------------------------------------------------------------------------

    fn handle(&mut self, job: Job) {
        match job {
            Job::SetLang(lang) => self.lang = lang,
            Job::Shutdown => {}
            Job::Connect => {
                if self.forced_demo {
                    self.emit_backend(true);
                    return;
                }
                if self.backend == Backend::Demo && self.pipe.is_connected() {
                    self.backend = Backend::Pipe;
                    self.mode = Mode::Service;
                    self.detail = None;
                    self.emit_backend(true);
                    return;
                }
                self.mode = Mode::Connecting;
                self.detail = None;
                self.emit_backend(true);
                self.connect_pipe_or_fallback(crate::pipe_client::CONNECT_TIMEOUT_MS);
            }
            Job::SetDemo(enabled) => {
                self.forced_demo = enabled;
                if enabled {
                    self.switch_to_demo(true, Some(text(self.lang, "Demo_ModeDetail")));
                } else {
                    self.mode = Mode::Connecting;
                    self.detail = None;
                    self.emit_backend(true);
                    self.connect_pipe_or_fallback(crate::pipe_client::CONNECT_TIMEOUT_MS);
                }
            }
            Job::Poll(request) => self.handle_poll(request),
            Job::History(request) => self.handle_history(request),
            Job::ConnectionLog { id, days } => self.handle_connection_log(id, days),
            Job::HostHistory { id, days } => self.handle_host_history(id, days),
            Job::QualityRead => self.handle_quality_read(),
            Job::QualitySave { change } => self.handle_quality_save(change),
            Job::SpeedTestStart => self.handle_speed_test_start(),
            Job::LatencyHistory { id, hours } => self.handle_latency_history(id, hours),
            Job::NewAppAlertsRead => self.handle_new_app_alerts_read(),
            Job::NewAppAlertsSave { enabled } => self.handle_new_app_alerts_save(enabled),
            Job::IpNamesRead => self.handle_ip_names_read(),
            Job::IpNamesSet { ip, name } => self.handle_ip_names_set(ip, name),
            Job::UrlLogRead { id } => self.handle_url_log_read(id),
            Job::UrlLogSettingsSave { enabled } => self.handle_url_log_settings_save(enabled),
            Job::UrlLogClear => self.handle_url_log_clear(),
            Job::Ports => self.handle_ports(),
            Job::HistoryRetentionRead { id } => self.handle_history_retention_read(id),
            Job::SaveHistoryRetention { id, change } => self.handle_history_retention_save(id, change),
            Job::RulesRefresh => self.refresh_rules(None),
            Job::SaveRule { rule, is_new } => self.handle_save_rule(rule, is_new),
            Job::ToggleRule { rule, enabled, target } => self.handle_toggle_rule(rule, enabled, &target),
            Job::DeleteRule { rule } => self.handle_delete_rule(rule),
            Job::Undo { command, target, is_alert } => self.handle_undo(&command, &target, is_alert),
            Job::SaveAlert { alert, is_new } => self.handle_save_alert(alert, is_new),
            Job::DeleteAlert { alert, name } => self.handle_delete_alert(alert, &name),
            Job::ImportRules { text, file_name } => self.handle_import_rules(&text, &file_name),
            Job::ExportRules { path } => self.handle_export_rules(&path),
            Job::ExportRulesText => self.handle_export_rules_text(),
            Job::AppSetLimit { pid, process_name, process_path, service_name, down, up } => {
                let lang = self.lang;
                let status = self.last_status.clone();
                let mut adapter = Adapter { worker: self };
                let outcome = actions::set_limit(
                    &mut adapter,
                    lang,
                    status.as_ref(),
                    &process_name,
                    down,
                    up,
                    service_name.as_deref(),
                    process_path.as_deref(),
                );
                let row = (!outcome.is_error).then(|| RowOverride { pid, limits: Some((down, up)), ..Default::default() });
                adapter.worker.emit(Event::AppOutcome { outcome, row });
            }
            Job::AppClearLimit { pid, process_name, process_path } => {
                let lang = self.lang;
                let status = self.last_status.clone();
                let mut adapter = Adapter { worker: self };
                let outcome = actions::clear_limit(&mut adapter, lang, status.as_ref(), &process_name, process_path.as_deref());
                let row = (!outcome.is_error).then(|| RowOverride { pid, limits: Some((0, 0)), ..Default::default() });
                adapter.worker.emit(Event::AppOutcome { outcome, row });
            }
            Job::AppBlock { pid, process_name, process_path } => {
                let lang = self.lang;
                let status = self.last_status.clone();
                let mut adapter = Adapter { worker: self };
                let outcome = actions::block(&mut adapter, lang, status.as_ref(), &process_name, process_path.as_deref());
                let row = (!outcome.is_error).then(|| RowOverride { pid, blocked: Some(true), ..Default::default() });
                adapter.worker.emit(Event::AppOutcome { outcome, row });
            }
            Job::AppUnblock { pid, process_name, process_path } => {
                let lang = self.lang;
                let status = self.last_status.clone();
                let ask = self.ask_mode_cache;
                let mut adapter = Adapter { worker: self };
                let outcome = actions::unblock(&mut adapter, lang, status.as_ref(), &process_name, process_path.as_deref(), ask);
                let row = (!outcome.is_error).then(|| RowOverride { pid, blocked: Some(false), ..Default::default() });
                adapter.worker.emit(Event::AppOutcome { outcome, row });
            }
            Job::AppSetPriority { pid, process_name, process_path, priority } => {
                let lang = self.lang;
                let status = self.last_status.clone();
                let ask = self.ask_mode_cache;
                let mut adapter = Adapter { worker: self };
                let outcome = actions::set_priority(&mut adapter, lang, status.as_ref(), &process_name, process_path.as_deref(), priority, ask);
                let row = (!outcome.is_error).then(|| RowOverride { pid, priority: Some(priority), ..Default::default() });
                adapter.worker.emit(Event::AppOutcome { outcome, row });
            }
            Job::AppRemoveAll { pid, process_name, process_path, services } => {
                let lang = self.lang;
                let mut adapter = Adapter { worker: self };
                let outcome = actions::remove_all(&mut adapter, lang, &process_name, services.as_deref(), process_path.as_deref());
                let row = (!outcome.is_error).then(|| RowOverride { pid, blocked: Some(false), limits: Some((0, 0)), ..Default::default() });
                adapter.worker.emit(Event::AppOutcome { outcome, row });
            }
            Job::ToggleAskMode(enabled) => self.handle_toggle_ask(enabled),
            Job::AnswerAsk(answer) => self.handle_answer_ask(answer),
            Job::ChangePcLimit(change) => self.handle_pc_limit(change),
            Job::Pause { stay } => {
                let lang = self.lang;
                let reply = self.command(&engine_pause::pause_command(stay));
                let status = engine_pause::parse_diagnostics(reply.as_deref());
                if let Some(s) = &status {
                    self.apply_status(s);
                }
                let notice = engine_pause::after_pause(lang, reply.as_deref(), status.as_ref(), stay);
                self.emit(Event::Engine { notice, status });
            }
            Job::Resume => {
                let lang = self.lang;
                let reply = self.command(engine_pause::RESUME_COMMAND);
                let status = engine_pause::parse_diagnostics(reply.as_deref());
                if let Some(s) = &status {
                    self.apply_status(s);
                }
                let notice = engine_pause::after_resume(lang, reply.as_deref(), status.as_ref());
                self.emit(Event::Engine { notice, status });
            }
            Job::Diagnose => self.handle_diagnose(),
            Job::UpdateCheck => self.handle_update_check(),
            Job::ProfilesRefresh => self.handle_profiles_refresh(),
            Job::ProfileCommands { commands, toast } => self.handle_profile_commands(&commands, toast),
            Job::ManagementRefresh => self.handle_management_refresh(),
            Job::SaveAutoPause(config) => self.handle_save_auto_pause(config),
            Job::SaveMetered(networks) => self.handle_save_metered(networks),
            Job::Backup { path } => self.handle_backup(&path),
            Job::PreviewRestore { path } => self.handle_restore_preview(&path),
            Job::Restore { path } => self.handle_restore(&path),
            Job::UpdateReleaseNotes => self.handle_update_notes(),
            Job::UpdateInstall { version } => self.handle_update_install(version),
        }
    }

    fn apply_status(&mut self, status: &DiagnosticInfo) {
        self.last_status = Some(status.clone());
    }

    // ----- polling -----------------------------------------------------------------------

    fn handle_poll(&mut self, request: PollRequest) {
        self.poll_counter = self.poll_counter.wrapping_add(1);
        if self.backend == Backend::Pipe && !self.forced_demo {
            self.ensure_backend_for_poll();
        }
        let data = match self.backend {
            Backend::Pipe => match self.poll_pipe(&request) {
                Some(data) => data,
                None => {
                    let message = self.pipe.last_error().unwrap_or("Service not running").to_string();
                    self.switch_to_demo(false, Some(message));
                    self.poll_demo(&request)
                }
            },
            Backend::Demo => self.poll_demo(&request),
        };
        self.emit(Event::Poll(data));
    }

    fn poll_pipe(&mut self, request: &PollRequest) -> Option<PollData> {
        let mut data = PollData { poll_no: request.poll_no, from_demo: false, ..Default::default() };
        let status_reply = self.pipe.send_command("STATUS");
        let status_reply = status_reply?;
        let diagnostics = engine_pause::parse_diagnostics(Some(&status_reply));
        data.status = diagnostics.clone();
        if let Some(status) = &diagnostics {
            self.apply_status(status);
            self.report_engine_state(status);
        }
        let snapshot_reply = self.pipe.send_command("SNAPSHOT")?;
        data.snapshot = serde_json::from_str::<TrafficSnapshot>(&snapshot_reply).ok();
        data.pc_limit_reply = self.pipe.send_command("PC_LIMIT");
        if let Some(limit) = data.pc_limit_reply.as_deref().and_then(|r| WholePcLimit::parse(r).ok()) {
            self.cached_pc_limit = limit;
        }
        if data.pc_limit_reply.is_some() {
            data.ask = self.pipe.send_command("ASK").and_then(|r| serde_json::from_str::<AskStatus>(&r).ok());
            if let Some(ask) = &data.ask {
                self.ask_mode_cache = ask.enabled;
            }
            data.alerts = self.pipe.send_command("ALERT_EVENTS").and_then(|r| serde_json::from_str::<Vec<BandwidthAlertEvent>>(&r).ok());
        }
        if request.include_quotas {
            data.quotas = self.pipe.send_command("QUOTAS").and_then(|r| serde_json::from_str::<Vec<QuotaState>>(&r).ok());
        }
        for pid in &request.expanded_pids {
            if let Some(reply) = self.pipe.send_command(&format!("CONNECTIONS {pid}")) {
                if let Ok(list) = serde_json::from_str::<Vec<OpenConnection>>(&reply) {
                    data.connections.push((*pid, list));
                }
            } else {
                return None;
            }
        }
        Some(data)
    }

    fn poll_demo(&mut self, request: &PollRequest) -> PollData {
        let mut data = PollData { poll_no: request.poll_no, from_demo: true, ..Default::default() };
        data.status = serde_json::from_str::<DiagnosticInfo>(&self.demo.execute("STATUS")).ok();
        if let Some(status) = &data.status {
            self.apply_status(status);
            self.report_engine_state(status);
        }
        data.snapshot = serde_json::from_str::<TrafficSnapshot>(&self.demo.execute("SNAPSHOT")).ok();
        data.pc_limit_reply = Some(self.demo.execute("PC_LIMIT"));
        self.cached_pc_limit = self.demo.pc_limit;
        data.ask = serde_json::from_str::<AskStatus>(&self.demo.execute("ASK")).ok();
        if let Some(ask) = &data.ask {
            self.ask_mode_cache = ask.enabled;
        }
        data.alerts = serde_json::from_str::<Vec<BandwidthAlertEvent>>(&self.demo.execute("ALERT_EVENTS")).ok();
        if request.include_quotas {
            data.quotas = serde_json::from_str::<Vec<QuotaState>>(&self.demo.execute("QUOTAS")).ok();
        }
        for pid in &request.expanded_pids {
            if let Ok(list) = serde_json::from_str::<Vec<OpenConnection>>(&self.demo.execute(&format!("CONNECTIONS {pid}"))) {
                data.connections.push((*pid, list));
            }
        }
        data
    }

    fn report_engine_state(&mut self, status: &DiagnosticInfo) {
        // Auto-pause start and end notices, matching `EnginePause.AfterPoll`.
        let previous = self.last_auto_paused.clone();
        let current = status
            .auto_paused_by_process
            .clone()
            .filter(|name| !name.trim().is_empty());
        if status.paused {
            if let Some(process) = current.as_ref().filter(|process| {
                previous
                    .as_deref()
                    .is_none_or(|prev| !prev.eq_ignore_ascii_case(process))
            }) {
                let lang = self.lang;
                let (body, warning) = match status
                    .driver_loaded_reason
                    .as_deref()
                    .filter(|reason| !reason.trim().is_empty())
                {
                    Some(reason) => (
                        crate::localization::format(
                            lang,
                            "AutoPause_StartedHeld_Body",
                            &[process, reason],
                        ),
                        true,
                    ),
                    None => (
                        crate::localization::format(lang, "AutoPause_Started_Body", &[process]),
                        false,
                    ),
                };
                let notice = EngineNotice {
                    title: Msg::new("AutoPause_Started_Title", &[]),
                    body,
                    is_warning: warning,
                };
                self.emit(Event::Engine {
                    notice,
                    status: Some(status.clone()),
                });
            }
        } else if status.running {
            if let Some(prev) = previous.filter(|process| !process.trim().is_empty()) {
                let lang = self.lang;
                let notice = EngineNotice {
                    title: Msg::new("AutoPause_Resumed_Title", &[]),
                    body: crate::localization::format(lang, "AutoPause_Resumed_Body", &[&prev]),
                    is_warning: false,
                };
                self.emit(Event::Engine {
                    notice,
                    status: Some(status.clone()),
                });
            }
        }
        self.last_auto_paused = current;
        if status.running || status.paused {
            self.stop_shown = false;
            return;
        }
        if self.stop_shown {
            return;
        }
        if let Some(notice) = engine_pause::engine_stopped_notice(self.lang, status) {
            self.stop_shown = true;
            let status = Some(status.clone());
            self.emit(Event::Engine { notice, status });
        }
    }

    // ----- history -----------------------------------------------------------------------

    fn handle_history(&mut self, request: HistoryRequest) {
        let now = chrono::Utc::now();
        let days = history::days_back(request.span, now);
        let command = history::chart_command(request.span, days, Some(&request.process));
        let reply = self.command(&command);
        let mut data = HistoryData {
            id: request.id,
            span: request.span,
            entries: None,
            top: None,
            process_names: None,
            error: None,
        };
        match &reply {
            None => data.error = Some(Msg::new("Rules_NoService", &[])),
            Some(r) => match history::parse_entries(Some(r)) {
                Some(entries) => {
                    data.entries = Some(history::filter_entries_for_span(entries, request.span, now));
                }
                None => {
                    data.error = Some(
                        actions::error_msg(Some(r)).unwrap_or_else(|| Msg::new("Rules_NoService", &[])),
                    );
                }
            },
        }
        // The Top apps table follows the selected range, as in OpenNetLimit 1.3.1.
        let top_reply = self.command(&history::top_command(days));
        match history::parse_top_entries(top_reply.as_deref()) {
            Some(top) => {
                data.process_names = Some(history::names_from_top(&top));
                data.top = Some(top);
            }
            None => {
                // Services before 1.3.1 only know a plain STATS_TOP (7 days, 20 apps).
                if let Some(top) = history::parse_top_entries(self.command("STATS_TOP").as_deref()) {
                    data.process_names = Some(history::names_from_top(&top));
                    data.top = Some(top);
                }
            }
        }
        if data.entries.is_none() && reply.is_none() && data.top.is_none() && top_reply.is_none() {
            data.error = Some(Msg::new("Rules_NoService", &[]));
        }
        self.emit(Event::History(data));
    }

    // ----- rules and alerts --------------------------------------------------------------

    fn load_rules_data(&mut self) -> RulesData {
        let rules_reply = self.command("RULES");
        let mut data = RulesData {
            rules: Vec::new(),
            quotas: Vec::new(),
            alerts: Vec::new(),
            rules_loaded: false,
            alerts_loaded: false,
            error: None,
        };
        match rules_reply.as_deref().and_then(|r| serde_json::from_str::<Vec<BandwidthRule>>(r).ok()) {
            Some(rules) => {
                data.rules = rules;
                data.rules_loaded = true;
            }
            None => {
                data.error = Some(actions::error_msg(rules_reply.as_deref()).unwrap_or_else(|| Msg::new("Rules_NoService", &[])));
                return data;
            }
        }
        let quotas_reply = self.command("QUOTAS");
        match quotas_reply.as_deref().and_then(|r| serde_json::from_str::<Vec<QuotaState>>(r).ok()) {
            Some(quotas) => data.quotas = quotas,
            None => {
                if data.error.is_none() {
                    data.error = Some(actions::error_msg(quotas_reply.as_deref()).unwrap_or_else(|| Msg::new("Rules_NoService", &[])));
                }
            }
        }
        let alerts_reply = self.command("ALERT_RULES");
        match alerts_reply.as_deref().and_then(|r| serde_json::from_str::<Vec<BandwidthAlertRule>>(r).ok()) {
            Some(alerts) => {
                data.alerts = alerts;
                data.alerts_loaded = true;
            }
            None => {
                if data.error.is_none() {
                    data.error = Some(actions::error_msg(alerts_reply.as_deref()).unwrap_or_else(|| Msg::new("Rules_NoService", &[])));
                }
            }
        }
        data
    }

    fn refresh_rules(&mut self, prefix_error: Option<Msg>) {
        let mut data = self.load_rules_data();
        if let Some(prefix) = prefix_error {
            data.error = Some(match data.error {
                Some(existing) => Msg::new_raw(format!("{} {}", prefix.resolve(self.lang), existing.resolve(self.lang))),
                None => prefix,
            });
        }
        self.emit(Event::Rules(data));
    }

    fn message(&self, msg: Msg, is_error: bool) {
        self.emit(Event::Message { msg, is_error });
    }

    fn handle_save_rule(&mut self, rule: BandwidthRule, is_new: bool) {
        let json = serde_json::to_string(&rule).unwrap_or_else(|_| "{}".into());
        let reply = self.command(&format!("{} {json}", if is_new { "ADD_RULE" } else { "UPDATE_RULE" }));
        let target = target_of(self.lang, &rule);
        if !is_new && is_rule_not_found(reply.as_deref()) {
            let msg = Msg::owned("Rules_Gone", &[target]);
            self.emit(Event::RulesChanged { msg, is_error: true, reload: true });
            self.refresh_rules(None);
            return;
        }
        if let Some(err) = actions::write_error_msg(reply.as_deref()) {
            self.message(err, true);
            return;
        }
        let key = if is_new { "Rules_Added" } else { "Rules_Saved" };
        let msg = Msg::owned(key, &[target]);
        self.emit(Event::RulesChanged { msg, is_error: false, reload: true });
        self.refresh_rules(None);
    }

    fn handle_toggle_rule(&mut self, rule: BandwidthRule, enabled: bool, target: &str) {
        let mut updated = rule.clone();
        updated.enabled = enabled;
        // Turning an expired rule back on clears its end time, so it runs again.
        if enabled {
            updated.active_until = None;
        }
        let json = serde_json::to_string(&updated).unwrap_or_else(|_| "{}".into());
        let reply = self.command(&format!("UPDATE_RULE {json}"));
        if is_rule_not_found(reply.as_deref()) {
            let msg = Msg::owned("Rules_Gone", &[target.to_string()]);
            self.emit(Event::RulesChanged { msg, is_error: true, reload: true });
            self.refresh_rules(None);
            return;
        }
        if let Some(err) = actions::write_error_msg(reply.as_deref()) {
            self.message(err, true);
            return;
        }
        let key = if enabled { "Rules_TurnedOn" } else { "Rules_TurnedOff" };
        let msg = Msg::owned(key, &[target.to_string()]);
        self.emit(Event::RulesChanged { msg, is_error: false, reload: true });
        self.refresh_rules(None);
    }

    fn handle_delete_rule(&mut self, rule: BandwidthRule) {
        let reply = self.command(&format!("REMOVE_RULE {}", rule.id));
        if let Some(err) = actions::write_error_msg(reply.as_deref()) {
            self.message(err, true);
            return;
        }
        let target = target_of(self.lang, &rule);
        let msg = Msg::owned("Rules_Deleted", &[target]);
        self.emit(Event::RulesChanged { msg, is_error: false, reload: true });
        self.refresh_rules(None);
    }

    fn handle_undo(&mut self, command: &str, target: &str, is_alert: bool) {
        // Undoing a restore puts the saved setup back with its own notice.
        if command.trim_start().starts_with("RESTORE ") {
            let reply = self.command(command);
            if let Some(err) = actions::write_error_msg(reply.as_deref()) {
                self.message(err, true);
                return;
            }
            let msg = Msg::new("Setup_RestoreUndone", &[]);
            self.emit(Event::RulesChanged { msg, is_error: false, reload: true });
            self.refresh_rules(None);
            return;
        }
        let reply = self.command(command);
        if let Some(err) = actions::write_error_msg(reply.as_deref()) {
            self.message(err, true);
            return;
        }
        let key = if is_alert { "Alerts_Restored" } else { "Rules_Restored" };
        let msg = Msg::owned(key, &[target.to_string()]);
        self.emit(Event::RulesChanged { msg, is_error: false, reload: true });
        self.refresh_rules(None);
    }

    fn handle_save_alert(&mut self, alert: BandwidthAlertRule, is_new: bool) {
        let json = serde_json::to_string(&alert).unwrap_or_else(|_| "{}".into());
        let reply = self.command(&format!("{} {json}", if is_new { "ADD_ALERT_RULE" } else { "UPDATE_ALERT_RULE" }));
        if let Some(err) = actions::write_error_msg(reply.as_deref()) {
            self.message(err, true);
            return;
        }
        let name = alert_name(self.lang, &alert);
        let key = if is_new { "Alerts_Added" } else { "Alerts_Saved" };
        let msg = Msg::owned(key, &[name]);
        self.emit(Event::RulesChanged { msg, is_error: false, reload: true });
        self.refresh_rules(None);
    }

    fn handle_delete_alert(&mut self, alert: BandwidthAlertRule, name: &str) {
        let reply = self.command(&format!("REMOVE_ALERT_RULE {}", alert.id));
        if let Some(err) = actions::write_error_msg(reply.as_deref()) {
            self.message(err, true);
            return;
        }
        let msg = Msg::owned("Alerts_Deleted", &[name.to_string()]);
        self.emit(Event::RulesChanged { msg, is_error: false, reload: true });
        self.refresh_rules(None);
    }

    fn handle_import_rules(&mut self, text: &str, file_name: &str) {
        let items = match parse_import(text) {
            Ok(items) => items,
            Err(key) => {
                self.message(Msg::new(key, &[]), true);
                return;
            }
        };
        let count = items.len();
        let compact = serde_json::Value::Array(items).to_string();
        let command = format!("IMPORT_RULES {compact}");
        if command.len() > 65536 {
            self.message(Msg::new("Rules_ImportTooBig", &[]), true);
            return;
        }
        let reply = self.command(&command);
        if let Some(err) = actions::write_error_msg(reply.as_deref()) {
            self.message(err, true);
            return;
        }
        let msg = Msg::owned("Rules_Imported", &[count.to_string(), file_name.to_string()]);
        self.emit(Event::RulesChanged { msg, is_error: false, reload: true });
        self.refresh_rules(None);
    }

    fn handle_export_rules(&mut self, path: &std::path::Path) {
        let reply = self.command("EXPORT_RULES");
        if let Some(err) = actions::error_msg(reply.as_deref()) {
            self.message(err, true);
            return;
        }
        let parsed: Option<serde_json::Value> = reply.as_deref().and_then(|r| serde_json::from_str(r).ok());
        let Some(value @ serde_json::Value::Array(_)) = parsed else {
            self.message(Msg::new("Rules_NoService", &[]), true);
            return;
        };
        let count = value.as_array().map(|a| a.len()).unwrap_or(0);
        let pretty = serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
        if let Err(e) = std::fs::write(path, pretty) {
            self.message(Msg::owned("Rules_FileError", &[e.to_string()]), true);
            return;
        }
        let file_name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        self.message(Msg::owned("Rules_Exported", &[count.to_string(), file_name]), false);
    }

    fn handle_export_rules_text(&mut self) {
        let reply = self.command("EXPORT_RULES");
        if let Some(err) = actions::error_msg(reply.as_deref()) {
            self.emit(Event::RulesText { text: None, error: Some(err) });
            return;
        }
        let parsed: Option<serde_json::Value> = reply.as_deref().and_then(|r| serde_json::from_str(r).ok());
        match parsed {
            Some(value @ serde_json::Value::Array(_)) => {
                let pretty = serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
                self.emit(Event::RulesText { text: Some(pretty), error: None });
            }
            _ => self.emit(Event::RulesText { text: None, error: Some(Msg::new("Rules_NoService", &[])) }),
        }
    }

    // ----- Ask mode and whole-PC limit ---------------------------------------------------

    fn handle_toggle_ask(&mut self, enabled: bool) {
        let body = serde_json::json!({ "enabled": enabled }).to_string();
        let reply = self.command(&format!("SET_ASK_MODE {body}"));
        if let Some(err) = actions::error_msg(reply.as_deref()) {
            self.emit(Event::AppOutcome { outcome: LimitOutcome::failed(err), row: None });
            return;
        }
        let ask: Option<AskStatus> = reply.as_deref().and_then(|r| serde_json::from_str(r).ok());
        let now_enabled = ask.as_ref().map(|a| a.enabled).unwrap_or(enabled);
        self.ask_mode_cache = now_enabled;
        if let Some(ask) = ask {
            self.emit(Event::Ask(ask));
        }
        let key = if now_enabled { "Ask_TurnedOn" } else { "Ask_TurnedOff" };
        self.emit(Event::AppOutcome { outcome: LimitOutcome::done(Msg::new(key, &[])), row: None });
    }

    fn handle_answer_ask(&mut self, answer: AskAnswer) {
        let json = serde_json::to_string(&answer).unwrap_or_else(|_| "{}".into());
        let reply = self.command(&format!("ASK_ANSWER {json}"));
        if let Some(err) = actions::error_msg(reply.as_deref()) {
            self.emit(Event::AskAnswerError { error: Some(err) });
            return;
        }
        self.emit(Event::AskAnswerError { error: None });
        if let Some(ask) = reply.as_deref().and_then(|r| serde_json::from_str::<AskStatus>(r).ok()) {
            self.ask_mode_cache = ask.enabled;
            self.emit(Event::Ask(ask));
        }
    }

    fn handle_pc_limit(&mut self, change: WholePcLimitChange) {
        if change.is_empty() {
            return;
        }
        let json = serde_json::to_string(&change).unwrap_or_else(|_| "{}".into());
        let reply = self.command(&format!("CHANGE_PC_LIMIT {json}"));
        self.emit(Event::PcLimit { sent: change.apply_to(self.current_pc_limit()), reply });
    }

    fn current_pc_limit(&self) -> WholePcLimit {
        self.cached_pc_limit
    }

    // ----- diagnostics and update check --------------------------------------------------

    fn handle_connection_log(&mut self, id: u64, days: i32) {
        let payload = serde_json::json!({ "days": days }).to_string();
        let history = self
            .command(&format!("CONNECTION_HISTORY {payload}"))
            .and_then(|reply| {
                let mut entries =
                    serde_json::from_str::<Vec<crate::connection_log::ConnectionLogEntry>>(&reply).ok()?;
                // The service returns history newest first; the tab loads oldest first and flips it.
                entries.reverse();
                Some(entries)
            });
        // Services without persisted history still answer the in-memory CONNECTION_LOG.
        let entries = history.or_else(|| {
            self.command("CONNECTION_LOG")
                .and_then(|reply| serde_json::from_str::<Vec<crate::connection_log::ConnectionLogEntry>>(&reply).ok())
        });
        self.emit(Event::ConnectionLog { id, entries });
    }

    fn handle_host_history(&mut self, id: u64, days: i32) {
        let payload = serde_json::json!({ "days": days }).to_string();
        let reply = self.command(&format!("HOSTS {payload}"));
        let (rows, error) = match reply {
            None => (None, Some(text(self.lang, "Hosts_Unavailable").to_string())),
            Some(raw) => match serde_json::from_str::<Vec<onl_core::models::HostUsageEntry>>(&raw) {
                Ok(rows) => (Some(rows), None),
                Err(_) => {
                    let detail = actions::error_msg(Some(&raw))
                        .map(|msg| msg.resolve(self.lang))
                        .unwrap_or_else(|| text(self.lang, "Hosts_Unavailable").to_string());
                    (None, Some(detail))
                }
            },
        };
        self.emit(Event::HostHistory { id, rows, error });
    }

    fn handle_quality_read(&mut self) {
        let (status, error) = match self.command("QUALITY") {
            None => (None, Some(text(self.lang, "Quality_Unavailable").to_string())),
            Some(raw) => match serde_json::from_str::<QualityStatus>(&raw) {
                Ok(status) => (Some(status), None),
                Err(_) => {
                    let detail = actions::error_msg(Some(&raw))
                        .map(|msg| msg.resolve(self.lang))
                        .unwrap_or_else(|| text(self.lang, "Quality_Unavailable").to_string());
                    (None, Some(detail))
                }
            },
        };
        self.emit(Event::Quality { status, error });
    }

    fn handle_quality_save(&mut self, change: QualitySettingsChange) {
        let payload = serde_json::to_string(&change).unwrap_or_else(|_| "{}".into());
        let reply = self.command(&format!("SET_QUALITY {payload}"));
        self.emit(Event::QualitySaved { reply });
    }

    fn handle_speed_test_start(&mut self) {
        let reply = self.command("RUN_SPEED_TEST");
        self.emit(Event::SpeedTestStarted { reply });
    }

    fn handle_latency_history(&mut self, id: u64, hours: i32) {
        let payload = serde_json::json!({ "hours": hours }).to_string();
        let reply = self.command(&format!("LATENCY_HISTORY {payload}"));
        let (buckets, error) = match reply {
            None => (None, Some(text(self.lang, "Quality_Unavailable").to_string())),
            Some(raw) => match serde_json::from_str::<Vec<LatencyBucket>>(&raw) {
                Ok(buckets) => (Some(buckets), None),
                Err(_) => {
                    let detail = actions::error_msg(Some(&raw))
                        .map(|msg| msg.resolve(self.lang))
                        .unwrap_or_else(|| text(self.lang, "Quality_Unavailable").to_string());
                    (None, Some(detail))
                }
            },
        };
        self.emit(Event::LatencyHistory { id, buckets, error });
    }

    fn handle_new_app_alerts_read(&mut self) {
        let (status, error) = match self.command("NEW_APP_ALERTS") {
            None => (None, Some(text(self.lang, "Settings_NewAppAlertsFailed").to_string())),
            Some(raw) => match serde_json::from_str::<NewAppAlertsStatus>(&raw) {
                Ok(status) => (Some(status), None),
                Err(_) => {
                    let detail = actions::error_msg(Some(&raw))
                        .map(|msg| msg.resolve(self.lang))
                        .unwrap_or_else(|| text(self.lang, "Settings_NewAppAlertsFailed").to_string());
                    (None, Some(detail))
                }
            },
        };
        self.emit(Event::NewAppAlerts { status, error });
    }

    fn handle_new_app_alerts_save(&mut self, enabled: bool) {
        let payload = serde_json::json!({ "enabled": enabled }).to_string();
        let reply = self.command(&format!("SET_NEW_APP_ALERTS {payload}"));
        self.emit(Event::NewAppAlertsSaved { reply });
    }

    fn handle_ip_names_read(&mut self) {
        let (status, error) = match self.command("IP_NAMES") {
            None => (None, Some(text(self.lang, "IpNames_Unavailable").to_string())),
            Some(raw) => match serde_json::from_str::<IpNamesStatus>(&raw) {
                Ok(status) => (Some(status), None),
                Err(_) => {
                    let detail = actions::error_msg(Some(&raw))
                        .map(|msg| msg.resolve(self.lang))
                        .unwrap_or_else(|| text(self.lang, "IpNames_Unavailable").to_string());
                    (None, Some(detail))
                }
            },
        };
        self.emit(Event::IpNames { status, error });
    }

    fn handle_ip_names_set(&mut self, ip: String, name: String) {
        let payload = serde_json::json!({ "ip": ip, "name": name }).to_string();
        let reply = self.command(&format!("SET_IP_NAME {payload}"));
        self.emit(Event::IpNamesSaved { reply });
    }

    fn handle_url_log_read(&mut self, id: u64) {
        let query = UrlLogQuery {
            limit: 500,
            ..Default::default()
        };
        let payload = serde_json::to_string(&query).unwrap_or_else(|_| "{}".into());
        let (status, error) = match self.command(&format!("URL_LOG {payload}")) {
            None => (None, Some(text(self.lang, "UrlLog_Unavailable").to_string())),
            Some(raw) => match serde_json::from_str::<UrlLogStatus>(&raw) {
                Ok(status) => (Some(status), None),
                Err(_) => {
                    let detail = actions::error_msg(Some(&raw))
                        .map(|msg| msg.resolve(self.lang))
                        .unwrap_or_else(|| text(self.lang, "UrlLog_Unavailable").to_string());
                    (None, Some(detail))
                }
            },
        };
        self.emit(Event::UrlLog { id, status, error });
    }

    fn handle_url_log_settings_save(&mut self, enabled: bool) {
        let payload = serde_json::json!({ "urlLogging": enabled }).to_string();
        let reply = self.command(&format!("SET_URL_LOGGING {payload}"));
        self.emit(Event::UrlLogSettingsSaved { reply });
    }

    fn handle_url_log_clear(&mut self) {
        let reply = self.command("CLEAR_URL_LOG");
        self.emit(Event::UrlLogCleared { reply });
    }

    fn handle_ports(&mut self) {
        let reply = self.command("PORTS");
        let (rows, error) = match reply {
            None => (None, Some(text(self.lang, "PortLookup_Unavailable").to_string())),
            Some(raw) => match serde_json::from_str::<Vec<crate::port_lookup::PortRow>>(&raw) {
                Ok(rows) => (Some(rows), None),
                Err(_) => {
                    let detail = actions::error_msg(Some(&raw))
                        .map(|msg| msg.resolve(self.lang))
                        .unwrap_or_else(|| text(self.lang, "PortLookup_Unavailable").to_string());
                    (None, Some(detail))
                }
            },
        };
        self.emit(Event::Ports { rows, error });
    }

    fn handle_history_retention_read(&mut self, id: u64) {
        let reply = self.command("HISTORY");
        self.emit(Event::HistoryRetentionRead { id, reply });
    }

    fn handle_history_retention_save(&mut self, id: u64, change: HistoryRetentionChange) {
        let json = serde_json::to_string(&change).unwrap_or_else(|_| "{}".into());
        let reply = self.command(&format!("SET_HISTORY {json}"));
        self.emit(Event::HistoryRetentionSaved { id, reply });
    }

    fn handle_diagnose(&mut self) {
        let commands = [
            "STATUS",
            "SNAPSHOT",
            "RULES",
            "PC_LIMIT",
            "ASK",
            "QUOTAS",
            "ALERT_RULES",
            "ALERT_EVENTS",
            "CONNECTION_LOG",
            "HISTORY",
            "PLUGINS",
            "GROUPS",
        ];
        let mut replies: Vec<(String, Option<String>)> = Vec::new();
        for command in commands {
            let reply = self.command(command);
            replies.push((command.to_string(), reply));
        }
        let dir = settings::settings_dir().join("diagnostics");
        let data_dir = crate::diagnostics::service_data_folder();
        let extra = crate::diagnostics::system_details();
        let mut options = crate::diagnostics::BundleOptions::new(chrono::Utc::now(), self.lang);
        options.data_dir = Some(data_dir.as_path());
        options.extra_environment = Some(extra.as_str());
        match crate::diagnostics::write_bundle(&dir, &replies, &options) {
            Ok(result) => {
                let path_text = result.output_path.clone();
                let mut saved = if result.warnings.is_empty() {
                    crate::localization::format(self.lang, "Diagnose_Saved", &[&path_text])
                } else {
                    crate::localization::format(
                        self.lang,
                        "Diagnose_SavedWithWarnings",
                        &[&path_text, &result.warnings.join(" ")],
                    )
                };
                if !result.cautions.is_empty() {
                    let cautions = result.cautions.join(" ");
                    let text = crate::localization::format(self.lang, "Diagnose_Cautions", &[&cautions]);
                    saved = format!("{saved} {text}");
                }
                let message = Msg::new_raw(saved);
                self.emit(Event::Diagnostics { message, detail: Some(path_text), is_error: false });
            }
            Err(e) => {
                let message = Msg::owned("Diagnose_Failed", &[e.to_string()]);
                self.emit(Event::Diagnostics { message, detail: None, is_error: true });
            }
        }
    }

    fn handle_update_check(&mut self) {
        let checker = settings::update_checker();
        if checker.disabled_by_policy() {
            self.emit(Event::UpdateChecked { result: Ok(None) });
            return;
        }
        let events = self.events.clone();
        std::thread::spawn(move || {
            let result = settings::fetch_latest_tag();
            match result {
                Ok(tag) => {
                    let mut state = checker.load();
                    if state.enabled {
                        // `record_answer` also saves the check time; the next check waits a day.
                        let _ = checker.record_answer(&mut state, tag.clone(), settings::current_version());
                    }
                    let _ = events.send(Event::UpdateChecked { result: Ok(tag) });
                }
                Err(e) => {
                    let _ = events.send(Event::UpdateChecked { result: Err(e) });
                }
            }
        });
    }

    // ----- profiles ------------------------------------------------------------------------

    fn handle_profiles_refresh(&mut self) {
        let lang = self.lang;
        let reply = self.command("PROFILES");
        let result = match reply.as_deref() {
            None => Err(actions::error_msg(None).map(|m| m.resolve(lang)).unwrap_or_default()),
            Some(raw) => match actions::error_msg(Some(raw)) {
                Some(err) => Err(err.resolve(lang)),
                None => match serde_json::from_str::<ProfilesSnapshot>(raw) {
                    Ok(snapshot) => Ok(snapshot),
                    Err(_) => Err(text(lang, "Settings_InvalidServiceResponse")),
                },
            },
        };
        self.emit(Event::Profiles { result });
    }

    fn handle_profile_commands(&mut self, commands: &[String], toast: Option<Msg>) {
        if commands.is_empty() {
            return;
        }
        let lang = self.lang;
        let mut last_reply = None;
        for command in commands {
            let reply = self.command(command);
            if let Some(err) = actions::error_msg(reply.as_deref()) {
                self.emit(Event::ProfileCommandDone {
                    result: Err(err.resolve(lang)),
                    toast: None,
                });
                return;
            }
            last_reply = reply;
        }
        let snapshot = last_reply
            .as_deref()
            .and_then(|raw| serde_json::from_str::<ProfilesSnapshot>(raw).ok());
        match snapshot {
            Some(snapshot) => {
                self.emit(Event::ProfileCommandDone {
                    result: Ok(snapshot),
                    toast,
                });
                self.refresh_rules(None);
            }
            None => self.emit(Event::ProfileCommandDone {
                result: Err(text(lang, "Settings_InvalidServiceResponse")),
                toast: None,
            }),
        }
    }

    // ----- auto-pause, metered networks, backup / restore ---------------------------------

    fn reply_or_error<'a>(&self, reply: Option<&'a str>) -> Result<&'a str, Msg> {
        match reply {
            None => Err(actions::error_msg(None).unwrap_or_else(|| Msg::new("Rules_NoService", &[]))),
            Some(raw) => match actions::error_msg(Some(raw)) {
                Some(err) => Err(err),
                None => Ok(raw),
            },
        }
    }

    fn handle_management_refresh(&mut self) {
        let lang = self.lang;
        let auto_reply = self.command("AUTO_PAUSE");
        let (auto_pause, auto_pause_error) = match self.reply_or_error(auto_reply.as_deref()) {
            Ok(raw) => match serde_json::from_str::<AutoPauseConfig>(raw) {
                Ok(config) => (Some(config), None),
                Err(_) => (None, Some(text(lang, "Settings_InvalidServiceResponse"))),
            },
            Err(msg) => (None, Some(msg.resolve(lang))),
        };
        let metered_reply = self.command("METERED_NETWORKS");
        let (metered, metered_error) = match self.reply_or_error(metered_reply.as_deref()) {
            Ok(raw) => match serde_json::from_str::<MeteredNetworks>(raw) {
                Ok(networks) => (Some(networks), None),
                Err(_) => (None, Some(text(lang, "Settings_InvalidServiceResponse"))),
            },
            Err(msg) => (None, Some(msg.resolve(lang))),
        };
        self.emit(Event::Management {
            auto_pause,
            auto_pause_error,
            metered,
            metered_error,
        });
    }

    fn handle_save_auto_pause(&mut self, config: AutoPauseConfig) {
        let lang = self.lang;
        let payload = serde_json::to_string(&config.normalized()).unwrap_or_else(|_| "{}".into());
        let reply = self.command(&format!("SET_AUTO_PAUSE {payload}"));
        let result = match self.reply_or_error(reply.as_deref()) {
            Ok(raw) => match serde_json::from_str::<AutoPauseConfig>(raw) {
                Ok(saved) => Ok(saved),
                Err(_) => Err(text(lang, "Settings_InvalidServiceResponse")),
            },
            Err(msg) => Err(msg.resolve(lang)),
        };
        self.emit(Event::AutoPauseSaved { result });
    }

    fn handle_save_metered(&mut self, networks: MeteredNetworks) {
        let lang = self.lang;
        let payload = serde_json::to_string(&networks.normalized()).unwrap_or_else(|_| r#"{"names":[]}"#.into());
        let reply = self.command(&format!("SET_METERED_NETWORKS {payload}"));
        let result = match self.reply_or_error(reply.as_deref()) {
            Ok(raw) => match serde_json::from_str::<MeteredNetworks>(raw) {
                Ok(saved) => Ok(saved),
                Err(_) => Err(text(lang, "Settings_InvalidServiceResponse")),
            },
            Err(msg) => Err(msg.resolve(lang)),
        };
        self.emit(Event::MeteredSaved { result });
    }

    fn handle_backup(&mut self, path: &std::path::Path) {
        let reply = self.command("BACKUP");
        if let Some(err) = actions::error_msg(reply.as_deref()) {
            self.emit(Event::BackupSaved { result: Err(err) });
            return;
        }
        let raw = reply.unwrap_or_default();
        let content = match serde_json::from_str::<serde_json::Value>(&raw) {
            Ok(value) => serde_json::to_string_pretty(&value).unwrap_or(raw),
            Err(_) => raw,
        };
        let result = match std::fs::write(path, content) {
            Ok(()) => Ok(path.to_string_lossy().to_string()),
            Err(e) => Err(Msg::owned("Rules_FileError", &[e.to_string()])),
        };
        self.emit(Event::BackupSaved { result });
    }

    /// Reads a backup file as one-line JSON for the pipe, capped at 1 MB like `onl restore`.
    fn read_backup_file(path: &std::path::Path) -> Result<(String, String), Msg> {
        const MAX_BYTES: u64 = 1024 * 1024;
        let file_name = path
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_default();
        let meta = std::fs::metadata(path).map_err(|e| Msg::owned("Rules_FileError", &[e.to_string()]))?;
        if meta.len() > MAX_BYTES {
            return Err(Msg::owned(
                "Rules_FileError",
                &[format!("the file is larger than {} KB", MAX_BYTES / 1024)],
            ));
        }
        let bytes = std::fs::read(path).map_err(|e| Msg::owned("Rules_FileError", &[e.to_string()]))?;
        let text = String::from_utf8_lossy(&bytes);
        let text = text.trim_start_matches('\u{feff}');
        let value: serde_json::Value = serde_json::from_str(text)
            .map_err(|e| Msg::owned("Rules_FileError", &[e.to_string()]))?;
        let compact = serde_json::to_string(&value)
            .map_err(|e| Msg::owned("Rules_FileError", &[e.to_string()]))?;
        Ok((compact, file_name))
    }

    fn handle_restore_preview(&mut self, path: &std::path::Path) {
        let file_name = path
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_default();
        let (compact, file_name) = match Self::read_backup_file(path) {
            Ok((compact, name)) => (compact, if name.is_empty() { file_name } else { name }),
            Err(msg) => {
                self.emit(Event::RestorePreview {
                    path: path.to_path_buf(),
                    file_name,
                    result: Err(msg),
                });
                return;
            }
        };
        let reply = self.command(&format!("PREVIEW_RESTORE {compact}"));
        let result = match self.reply_or_error(reply.as_deref()) {
            Ok(raw) => match serde_json::from_str::<RestoreResult>(raw) {
                Ok(preview) => Ok(preview),
                Err(_) => Err(Msg::new("Settings_InvalidServiceResponse", &[])),
            },
            Err(msg) => Err(msg),
        };
        self.emit(Event::RestorePreview {
            path: path.to_path_buf(),
            file_name,
            result,
        });
    }

    fn handle_restore(&mut self, path: &std::path::Path) {
        let file_name = path
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_default();
        let (compact, file_name) = match Self::read_backup_file(path) {
            Ok((compact, name)) => (compact, if name.is_empty() { file_name } else { name }),
            Err(msg) => {
                self.emit(Event::RestoreDone {
                    file_name,
                    result: Err(msg),
                    before_backup: None,
                });
                return;
            }
        };
        // Keep what was here so Undo can put it back.
        let before = self.command("BACKUP");
        let before_backup = self
            .reply_or_error(before.as_deref())
            .ok()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
            .and_then(|value| serde_json::to_string(&value).ok());
        let reply = self.command(&format!("RESTORE {compact}"));
        let result = match self.reply_or_error(reply.as_deref()) {
            Ok(raw) => match serde_json::from_str::<RestoreResult>(raw) {
                Ok(restored) => Ok(restored),
                Err(_) => Err(Msg::new("Settings_InvalidServiceResponse", &[])),
            },
            Err(msg) => Err(msg),
        };
        let ok = result.is_ok();
        self.emit(Event::RestoreDone {
            file_name,
            result,
            before_backup: if ok { before_backup } else { None },
        });
        if ok {
            self.refresh_rules(None);
        }
    }

    // ----- in-app updater ------------------------------------------------------------------

    fn handle_update_notes(&mut self) {
        let events = self.events.clone();
        std::thread::spawn(move || {
            let result = update_install::fetch_release_notes();
            let _ = events.send(Event::UpdateReleaseNotes { result });
        });
    }

    fn handle_update_install(&mut self, version: Version) {
        let events = self.events.clone();
        std::thread::spawn(move || {
            let outcome = update_install::install_update(&version, |progress| {
                let _ = events.send(Event::UpdateInstallProgress { progress });
            });
            let _ = events.send(Event::UpdateInstallDone { outcome });
        });
    }
}
