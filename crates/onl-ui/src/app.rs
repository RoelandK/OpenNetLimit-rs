//! Application state, backend event handling and the eframe `App` implementation.

use crate::engine_pause::paused_detail;
use crate::history::{self, HistoryEntry, ALL_PROCESSES};
use crate::localization::{format as tr, text, Lang};
use crate::process_pins::ProcessPins;
use crate::process_view::{
    self, sort_rows, update_connections, PcLimitCard, ProcessRow, RowOverride, SortColumn, SortDirection,
};
use crate::rules_view::{
    sort_alerts_for_display, sort_rules_for_display, AlertDraft, DraftField, Msg, QuotaState, RuleDraft,
};
use crate::settings::{self, Theme};
use crate::ui;
use crate::win_ffi;
use crate::worker::{
    self, BackendInfo, Event, HistoryRequest, Job, Mode, PollData, PollRequest, RulesData, WorkerHandle,
};
use eframe::egui::{self, Frame, Margin};
use onl_core::ipc::DiagnosticInfo;
use onl_core::models::*;
use onl_core::update_checker;
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Tab {
    #[default]
    Realtime,
    Rules,
    History,
    Settings,
}

impl Tab {
    pub const ALL: [Tab; 4] = [Tab::Realtime, Tab::Rules, Tab::History, Tab::Settings];
    pub fn label_key(self) -> &'static str {
        match self {
            Tab::Realtime => "Tab_Realtime",
            Tab::Rules => "Tab_Rules",
            Tab::History => "Tab_History",
            Tab::Settings => "Tab_Settings",
        }
    }
}

/// A deleted rule or alert the message bar offers to put back.
#[derive(Clone, Debug)]
pub struct UndoEntry {
    pub command: String,
    pub target: String,
    pub is_alert: bool,
}

/// A transient notice (engine stopped, bandwidth alert, quota used up, pause result).
#[derive(Clone, Debug)]
pub struct Notice {
    pub title: String,
    pub body: String,
    pub warning: bool,
    pub shown_at: Instant,
}

#[derive(Clone, Debug)]
pub struct RuleEditorState {
    pub original: Option<BandwidthRule>,
    pub draft: RuleDraft,
    pub error: Option<(&'static str, DraftField)>,
}

impl RuleEditorState {
    pub fn new(original: Option<BandwidthRule>) -> Self {
        let draft = match &original {
            Some(rule) => RuleDraft::from_rule(rule),
            None => RuleDraft::default(),
        };
        Self { original, draft, error: None }
    }
}

#[derive(Clone, Debug)]
pub struct AlertEditorState {
    pub original: Option<BandwidthAlertRule>,
    pub draft: AlertDraft,
    pub error: Option<&'static str>,
}

impl AlertEditorState {
    pub fn new(original: Option<BandwidthAlertRule>) -> Self {
        let draft = match &original {
            Some(alert) => AlertDraft::from_alert(alert),
            None => AlertDraft::default(),
        };
        Self { original, draft, error: None }
    }
}

#[derive(Clone, Debug)]
pub struct ImportTextState {
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct ExportTextState {
    pub text: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SetLimitKind {
    Process,
    WholePc,
}

/// The Set Bandwidth Limit dialog's fields.
#[derive(Clone, Debug)]
pub struct SetLimitState {
    pub kind: SetLimitKind,
    pub pid: Option<u32>,
    pub process_name: String,
    pub process_path: Option<String>,
    pub process_label: String,
    pub services: Vec<String>,
    pub picked_service: usize,
    pub download: String,
    pub upload: String,
    pub include_lan: bool,
    pub shown_include_lan: bool,
    pub track_edits: bool,
    pub download_edited: bool,
    pub upload_edited: bool,
    pub error: Option<String>,
}

impl SetLimitState {
    pub fn for_process(lang: Lang, pid: u32, process_name: &str, process_path: Option<&str>, services: &[String]) -> Self {
        let label = if services.len() == 1 {
            tr(lang, "SetLimit_ServiceLabel", &[&services[0]])
        } else if services.len() > 1 {
            text(lang, "SetLimit_ServicePick")
        } else {
            tr(lang, "SetLimit_ProcessLabel", &[process_name])
        };
        Self {
            kind: SetLimitKind::Process,
            pid: Some(pid),
            process_name: process_name.to_string(),
            process_path: process_path.map(|p| p.to_string()),
            process_label: label,
            services: services.to_vec(),
            picked_service: 0,
            download: "0".into(),
            upload: "0".into(),
            include_lan: false,
            shown_include_lan: false,
            track_edits: false,
            download_edited: false,
            upload_edited: false,
            error: None,
        }
    }

    pub fn for_whole_pc(lang: Lang, current: &WholePcLimit) -> Self {
        Self {
            kind: SetLimitKind::WholePc,
            pid: None,
            process_name: String::new(),
            process_path: None,
            process_label: text(lang, "PcLimit_Scope"),
            services: Vec::new(),
            picked_service: 0,
            download: crate::format::kilobytes_for_display(current.download_bytes_per_second).to_string(),
            upload: crate::format::kilobytes_for_display(current.upload_bytes_per_second).to_string(),
            include_lan: current.include_lan,
            shown_include_lan: current.include_lan,
            track_edits: true,
            download_edited: false,
            upload_edited: false,
            error: None,
        }
    }

    pub fn service_name(&self) -> Option<String> {
        if self.services.is_empty() {
            None
        } else {
            self.services.get(self.picked_service).or(self.services.first()).cloned()
        }
    }

    pub fn shared_note(&self, lang: Lang) -> Option<String> {
        let service = self.service_name()?;
        process_view::shared_note(lang, &service, &self.services)
    }
}

/// First-run setup wizard state.
#[derive(Clone, Debug, Default)]
pub struct WizardState {
    pub step: usize,
}

pub const WIZARD_STEPS: usize = 3;

pub struct OnlApp {
    pub worker: WorkerHandle,
    pub lang: Lang,
    pub theme: Theme,
    pub backend: BackendInfo,
    pub is_admin: bool,
    pub service_installed: Option<bool>,
    pub tab: Tab,
    pub edit_ctx: Option<egui::Context>,

    // Real-time tab
    pub rows: Vec<ProcessRow>,
    pub sort_column: SortColumn,
    pub sort_dir: SortDirection,
    pub process_search: String,
    pub active_only: bool,
    /// Column widths of the Applications table: resizable, saved per user (see `table_columns`).
    pub columns: crate::table_columns::ProcessColumns,
    /// Pinned ("sticky") processes: their rows stay at the top in pin order, saved per user
    /// (see `process_pins`).
    pub pins: ProcessPins,
    /// Whole-list pin: rows keep their order as speeds change, saved per user.
    pub pin_overview: bool,
    /// Base order of rows while the whole list is pinned (row keys, see `row_order_key`).
    pub overview_order: Vec<String>,
    /// The notification-area icon (None when it couldn't be created).
    pub tray: Option<crate::tray::Tray>,
    pub total_down: i64,
    pub total_up: i64,
    pub chart_down: VecDeque<f64>,
    pub chart_up: VecDeque<f64>,
    pub pc_card: PcLimitCard,
    pub limit_message: Option<(Msg, bool)>,
    pub selected_pid: Option<u32>,
    pub last_status: Option<DiagnosticInfo>,
    pub active_apps: i32,
    pub active_rule_count: i32,
    pub recent_alert_count: i32,
    pub seen_alert_ids: HashSet<Uuid>,
    pub alerts_initialized: bool,
    pub quota_used_up: Option<HashSet<Uuid>>,
    pub ask: AskStatus,
    pub ask_panel_open: bool,
    pub ask_index: usize,
    pub ask_download: String,
    pub ask_upload: String,
    pub ask_error: Option<String>,
    pub ask_answering: bool,
    pub engine_working: bool,
    pub stay_paused: bool,
    pub poll_no: u64,

    // Rules tab
    pub rules: Vec<BandwidthRule>,
    pub quotas: HashMap<Uuid, QuotaState>,
    pub alerts: Vec<BandwidthAlertRule>,
    pub rules_loaded: bool,
    pub alerts_loaded: bool,
    pub rules_pending: bool,
    /// The Rules tab's filter box (app, group, profile, state, ...).
    pub rules_filter: String,
    pub selected_rule: Option<Uuid>,
    pub selected_alert: Option<Uuid>,
    pub rules_message: Option<(Msg, bool)>,
    pub undo: Option<UndoEntry>,
    pub pending_undo: Option<UndoEntry>,
    pub rule_editor: Option<RuleEditorState>,
    pub alert_editor: Option<AlertEditorState>,
    pub import_text: Option<ImportTextState>,
    pub export_text: Option<ExportTextState>,

    // History tab
    /// The range picked in the History tab (24 hours, 7 days, 30 days, 90 days or 12 months).
    pub history_span: history::HistorySpan,
    pub history_process: String,
    pub history_names: Vec<String>,
    pub history_entries: Vec<HistoryEntry>,
    /// Top apps for the selected range, as the service reported them.
    pub history_top: Vec<history::TopEntry>,
    /// The range the entries currently shown belong to (what Export writes).
    pub history_showing_span: history::HistorySpan,
    pub history_req_id: u64,
    pub history_pending: bool,
    pub history_loaded: bool,
    pub history_message: Option<(String, bool)>,

    // Settings
    pub diagnostics_message: Option<(String, bool)>,
    pub diagnostics_detail: Option<String>,
    pub diagnostics_working: bool,
    pub updates_policy_disabled: bool,
    pub updates_enabled: bool,
    pub update_available: Option<update_checker::UpdateInfo>,
    pub updates_working: bool,
    pub updates_checked_at: Option<chrono::DateTime<chrono::Utc>>,
    pub updates_latest_tag: Option<String>,
    pub updates_error: Option<String>,

    // Dialogs / overlays
    pub set_limit: Option<SetLimitState>,
    pub wizard: Option<WizardState>,
    pub notice: Option<Notice>,

    last_poll: Instant,
    last_update_check: Instant,
    /// Docs screenshot mode (env `OPENNETLIMIT_UI_SCREENSHOT=<dir>`): walks the tabs, saves a
    /// PNG of each and closes the window. `None` during normal use.
    screenshot: Option<ScreenshotRun>,
}

struct ScreenshotStep {
    tab: Tab,
    file: &'static str,
}

/// The tabs captured by screenshot mode, in order.
const SCREENSHOT_STEPS: &[ScreenshotStep] = &[
    ScreenshotStep { tab: Tab::Realtime, file: "realtime.png" },
    ScreenshotStep { tab: Tab::Rules, file: "rules.png" },
    ScreenshotStep { tab: Tab::History, file: "history.png" },
    ScreenshotStep { tab: Tab::Settings, file: "settings.png" },
];

struct ScreenshotRun {
    dir: std::path::PathBuf,
    index: usize,
    step_started: Instant,
    requested: bool,
}

impl OnlApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let ctx = &cc.egui_ctx;
        ui::install_fonts(ctx);

        let lang = match std::env::var("OPENNETLIMIT_UI_CULTURE") {
            Ok(value) if !value.trim().is_empty() => Lang::parse(&value),
            _ => match settings::load_saved_culture() {
                Some(saved) => Lang::parse(&saved),
                None => Lang::parse(win_ffi::system_language_tag()),
            },
        };
        let theme = Theme::load();
        ui::apply_theme(ctx, theme);

        let checker = settings::update_checker();
        let policy_disabled = checker.disabled_by_policy();
        let state = checker.load();
        let updates_enabled = state.enabled && !policy_disabled;
        let update_available = if updates_enabled { checker.cached_newer(settings::current_version()) } else { None };

        let now = Instant::now();
        // OpenNetLimit 1.3.1: the Applications table remembers the column it was sorted by.
        let (sort_column, sort_dir) = crate::process_sort::load()
            .unwrap_or((SortColumn::Download, SortDirection::Descending));
        let worker_handle = worker::spawn();
        let tray = crate::tray::Tray::start(worker_handle.tx.clone());
        let mut app = Self {
            worker: worker_handle,
            lang,
            theme,
            backend: BackendInfo::connecting(),
            is_admin: win_ffi::is_admin(),
            service_installed: win_ffi::service_installed(),
            tab: Tab::Realtime,
            edit_ctx: Some(ctx.clone()),
            rows: Vec::new(),
            sort_column,
            sort_dir,
            process_search: String::new(),
            active_only: false,
            columns: crate::table_columns::ProcessColumns::load(),
            pins: ProcessPins::load(),
            pin_overview: crate::process_pins::load_list_pinned(),
            overview_order: Vec::new(),
            tray,
            total_down: 0,
            total_up: 0,
            chart_down: VecDeque::new(),
            chart_up: VecDeque::new(),
            pc_card: PcLimitCard::default(),
            limit_message: None,
            selected_pid: None,
            last_status: None,
            active_apps: 0,
            active_rule_count: 0,
            recent_alert_count: 0,
            seen_alert_ids: HashSet::new(),
            alerts_initialized: false,
            quota_used_up: None,
            ask: AskStatus::default(),
            ask_panel_open: false,
            ask_index: 0,
            ask_download: String::new(),
            ask_upload: String::new(),
            ask_error: None,
            ask_answering: false,
            engine_working: false,
            stay_paused: false,
            poll_no: 0,
            rules: Vec::new(),
            quotas: HashMap::new(),
            alerts: Vec::new(),
            rules_loaded: false,
            alerts_loaded: false,
            rules_pending: false,
            rules_filter: String::new(),
            selected_rule: None,
            selected_alert: None,
            rules_message: None,
            undo: None,
            pending_undo: None,
            rule_editor: None,
            alert_editor: None,
            import_text: None,
            export_text: None,
            history_span: history::HistorySpan::Last24Hours,
            history_process: ALL_PROCESSES.to_string(),
            history_names: vec![ALL_PROCESSES.to_string()],
            history_entries: Vec::new(),
            history_top: Vec::new(),
            history_showing_span: history::HistorySpan::Last24Hours,
            history_req_id: 0,
            history_pending: false,
            history_loaded: false,
            history_message: None,
            diagnostics_message: None,
            diagnostics_detail: None,
            diagnostics_working: false,
            updates_policy_disabled: policy_disabled,
            updates_enabled,
            update_available,
            updates_working: false,
            updates_checked_at: state.checked_at,
            updates_latest_tag: state.latest_tag.clone(),
            updates_error: None,
            set_limit: None,
            wizard: if settings::is_first_run() { Some(WizardState::default()) } else { None },
            notice: None,
            last_poll: now - Duration::from_secs(5),
            last_update_check: now,
            screenshot: std::env::var("OPENNETLIMIT_UI_SCREENSHOT")
                .ok()
                .map(|dir| dir.trim().to_string())
                .filter(|dir| !dir.is_empty())
                .map(|dir| ScreenshotRun {
                    dir: std::path::PathBuf::from(dir),
                    index: 0,
                    step_started: now,
                    requested: false,
                }),
        };
        app.send(Job::SetLang(lang));
        app.send(Job::Connect);
        app.seed_screenshot_demo_chart();
        // Screenshot mode should not print an "update available" banner into the saved frames.
        if app.updates_enabled && app.screenshot.is_none() {
            app.send(Job::UpdateCheck);
            app.updates_working = true;
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::Title(text(lang, "Main_WindowTitle")));
        app
    }

    /// Relaunches this program elevated through the UAC prompt and closes this window when
    /// Windows accepts the request.
    pub fn relaunch_as_admin(&mut self, ctx: &egui::Context) {
        if win_ffi::relaunch_as_admin() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        } else {
            self.diagnostics_message = Some((text(self.lang, "AdminBanner_RestartFailed"), true));
            self.diagnostics_detail = None;
        }
    }

    pub fn send(&self, job: Job) {
        let _ = self.worker.tx.send(job);
    }

    pub fn palette(&self) -> ui::Palette {
        ui::palette(self.theme)
    }

    pub fn t(&self, key: &str) -> String {
        text(self.lang, key)
    }

    pub fn f(&self, key: &str, args: &[&str]) -> String {
        tr(self.lang, key, args)
    }

    /// Why edits are unavailable, or None when they work. Demo mode always allows editing the
    /// sample data, since there is no admin service to ask.
    pub fn edit_hint(&self) -> Option<String> {
        if self.backend.is_demo() {
            return None;
        }
        if let Some(refused) = self.last_status.as_ref().and_then(|s| s.changes_refused.clone()) {
            return Some(refused);
        }
        if self.is_admin {
            None
        } else {
            Some(text(self.lang, "Menu_AdminRequired"))
        }
    }

    pub fn can_edit(&self) -> bool {
        self.edit_hint().is_none()
    }

    /// Pushes the current tray state (tooltip, menu labels, pause state) to the tray thread. The
    /// tray thread itself handles minimizing to tray, restoring and the menu's pause/resume/exit
    /// actions, so those keep working while egui isn't repainting a hidden window.
    fn update_tray_state(&mut self) {
        use crate::tray::{self, TrayMenuState};
        use crate::worker::Mode;
        let Some(tray) = &self.tray else {
            return;
        };
        let lang = self.lang;
        let connected = self.backend.mode == Mode::Service || self.backend.is_demo();
        let status = self.last_status.as_ref();
        let paused = status.is_some_and(|s| s.paused);
        let running = status.map_or(true, |s| s.running);
        let limits = tray::limits_in_force(&self.rows, &self.pc_card.limit);
        let tip = tray::tooltip(lang, connected, paused, running, limits);
        let can_control = self.can_control_engine();
        let state = TrayMenuState {
            tooltip: tip,
            show_label: text(lang, "Tray_Show"),
            pause_label: text(lang, "Tray_Pause"),
            resume_label: text(lang, "Tray_Resume"),
            stay_label: text(lang, "Tray_StayPaused"),
            exit_label: text(lang, "Tray_Exit"),
            can_pause: can_control,
            can_stay: can_control && paused,
            paused,
            stay_checked: self.stay_paused,
        };
        tray.set_state(state);
    }

    pub fn can_control_engine(&self) -> bool {
        !self.engine_working
            && self.backend.mode != Mode::Connecting
            && (self.backend.is_demo() || self.is_admin)
            && self.last_status.is_some()
    }

    pub fn is_paused(&self) -> bool {
        self.last_status.as_ref().is_some_and(|s| s.paused)
    }

    pub fn is_demo(&self) -> bool {
        self.backend.is_demo()
    }

    pub fn status_detail(&self) -> Option<String> {
        let status = self.last_status.as_ref()?;
        if status.paused {
            return Some(paused_detail(status).unwrap_or_else(|| text(self.lang, "Status_Paused_Detail")));
        }
        if !status.running {
            return Some(match status.engine_error.as_deref().filter(|e| !e.trim().is_empty()) {
                Some(err) => format!("{} {err}", text(self.lang, "Status_EngineFailed_Detail")),
                None => text(self.lang, "Status_EngineFailed_Detail"),
            });
        }
        None
    }

    pub fn set_language(&mut self, lang: Lang) {
        if self.lang == lang {
            return;
        }
        self.lang = lang;
        settings::save_culture(lang.code());
        self.send(Job::SetLang(lang));
        sort_rules_for_display(lang, &mut self.rules);
        sort_alerts_for_display(lang, &mut self.alerts);
        if let Some(ctx) = &self.edit_ctx {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(text(lang, "Main_WindowTitle")));
        }
    }

    pub fn toggle_language(&mut self) {
        self.set_language(self.lang.next());
    }

    pub fn toggle_theme(&mut self) {
        self.theme = self.theme.toggled();
        Theme::save(self.theme);
        if let Some(ctx) = &self.edit_ctx {
            ui::apply_theme(ctx, self.theme);
        }
    }

    pub fn set_demo_mode(&mut self, enabled: bool) {
        let marker = settings::settings_file("demo-mode");
        if enabled {
            let _ = std::fs::create_dir_all(settings::settings_dir());
            let _ = std::fs::write(marker, "1");
        } else {
            let _ = std::fs::remove_file(marker);
        }
        self.send(Job::SetDemo(enabled));
    }

    pub fn switch_tab(&mut self, tab: Tab) {
        if self.tab == tab {
            return;
        }
        self.tab = tab;
        match tab {
            Tab::Rules => self.refresh_rules(),
            Tab::History => self.request_history(),
            _ => {}
        }
    }

    pub fn refresh_rules(&mut self) {
        if self.rules_pending {
            return;
        }
        self.rules_pending = true;
        self.send(Job::RulesRefresh);
    }

    pub fn request_history(&mut self) {
        self.history_req_id = self.history_req_id.wrapping_add(1);
        self.history_pending = true;
        self.history_loaded = true;
        self.send(Job::History(HistoryRequest {
            id: self.history_req_id,
            span: self.history_span,
            process: self.history_process.clone(),
        }));
    }

    pub fn open_set_limit_for_row(&mut self, row: &ProcessRow) {
        if !self.can_edit() {
            return;
        }
        let services: &[String] = if process_view::is_service_host(&row.process_name) { &row.services } else { &[] };
        self.set_limit = Some(SetLimitState::for_process(self.lang, row.pid, &row.process_name, row.process_path.as_deref(), services));
    }

    pub fn open_pc_limit_dialog(&mut self) {
        if !self.can_edit() {
            return;
        }
        self.set_limit = Some(SetLimitState::for_whole_pc(self.lang, &self.pc_card.limit));
    }

    pub fn request_update_check(&mut self) {
        if self.updates_policy_disabled || !self.updates_enabled {
            return;
        }
        self.updates_working = true;
        self.updates_error = None;
        self.send(Job::UpdateCheck);
    }

    pub fn toggle_updates(&mut self) {
        if self.updates_policy_disabled {
            return;
        }
        self.updates_enabled = !self.updates_enabled;
        let checker = settings::update_checker();
        checker.set_enabled(self.updates_enabled);
        if self.updates_enabled {
            self.request_update_check();
        } else {
            self.updates_working = false;
            self.update_available = None;
        }
    }

    pub fn ask_pending_text(&self) -> String {
        let count = self.ask.pending.len();
        tr(
            self.lang,
            if count == 1 { "Ask_WaitingOne" } else { "Ask_WaitingMany" },
            &[&count.to_string()],
        )
    }

    // ----- event handling ----------------------------------------------------------------

    pub fn apply_ask_status(&mut self, ask: AskStatus) {
        let old_ids: Vec<Uuid> = self.ask.pending.iter().map(|p| p.id).collect();
        let arrived_id = ask.pending.iter().find(|p| !old_ids.contains(&p.id)).map(|p| p.id);
        self.ask = ask;
        if self.ask.pending.is_empty() {
            self.ask_index = 0;
            self.ask_panel_open = false;
            self.ask_download.clear();
            self.ask_upload.clear();
            self.ask_error = None;
            return;
        }
        if let Some(id) = arrived_id {
            self.ask_index = self.ask.pending.iter().position(|p| p.id == id).unwrap_or(0);
            self.ask_download.clear();
            self.ask_upload.clear();
            self.ask_error = None;
            self.ask_panel_open = true;
        } else if self.ask_index >= self.ask.pending.len() {
            self.ask_index = self.ask.pending.len() - 1;
        }
    }

    pub fn handle_event(&mut self, event: Event) {
        match event {
            Event::Backend(info) => {
                let previous = self.backend.clone();
                self.backend = info;
                if self.backend.mode == Mode::Connecting {
                    self.last_status = None;
                    self.rows.clear();
                } else {
                    // Switching between the real service and the demo backend (or changing which
                    // kind of demo mode is active) makes every list stale: drop it and reload.
                    let source_changed = previous.is_demo() != self.backend.is_demo()
                        || (self.backend.is_demo() && previous.demo_forced() != self.backend.demo_forced())
                        || (!self.backend.is_demo() && previous.mode != Mode::Service);
                    if source_changed {
                        self.pc_card.reconnected();
                        self.reconnect_reset();
                    } else if self.tab == Tab::Rules && !self.rules_pending {
                        self.refresh_rules();
                    }
                }
            }
            Event::Poll(data) => self.handle_poll(data),
            Event::History(data) => {
                if data.id != self.history_req_id {
                    return;
                }
                self.history_pending = false;
                if let Some(entries) = data.entries {
                    self.history_entries = entries;
                    self.history_showing_span = data.span;
                    self.history_message = None;
                }
                if let Some(top) = data.top {
                    self.history_top = top;
                }
                if let Some(names) = data.process_names {
                    self.history_names = names;
                }
                if let Some(err) = data.error {
                    if self.history_entries.is_empty() && self.history_top.is_empty() {
                        self.history_message = Some((err.resolve(self.lang), true));
                    }
                }
            }
            Event::Rules(data) => self.apply_rules_data(data),
            Event::Message { msg, is_error } => {
                self.rules_message = Some((msg, is_error));
            }
            Event::RulesChanged { msg, is_error, reload: _ } => {
                self.rules_message = Some((msg, is_error));
                if self.pending_undo.is_some() {
                    if is_error {
                        self.pending_undo = None;
                    } else {
                        self.undo = self.pending_undo.take();
                    }
                }
            }
            Event::AppOutcome { outcome, row } => {
                self.apply_row_override(row);
                if !outcome.is_error || !outcome.is_sentinel() {
                    self.limit_message = Some((outcome.msg, outcome.is_error));
                }
            }
            Event::Ask(ask) => self.apply_ask_status(ask),
            Event::AskAnswerError { error } => {
                self.ask_answering = false;
                self.ask_error = error.map(|m| m.resolve(self.lang));
            }
            Event::PcLimit { sent, reply } => {
                self.pc_card.answered(reply.as_deref(), sent);
            }
            Event::Engine { notice, status } => {
                self.engine_working = false;
                let lang = self.lang;
                self.notice = Some(Notice {
                    title: notice.resolve_title(lang),
                    body: notice.body.clone(),
                    warning: notice.is_warning,
                    shown_at: Instant::now(),
                });
                if let Some(status) = status {
                    self.stay_paused = status.stay_paused;
                    self.active_rule_count = status.active_rules;
                    self.last_status = Some(status);
                }
            }
            Event::Diagnostics { message, detail, is_error } => {
                self.diagnostics_working = false;
                self.diagnostics_message = Some((message.resolve(self.lang), is_error));
                self.diagnostics_detail = detail;
            }
            Event::UpdateChecked { result } => {
                self.updates_working = false;
                match result {
                    Ok(tag) => {
                        self.updates_error = None;
                        self.updates_latest_tag = tag.clone();
                        self.updates_checked_at = Some(chrono::Utc::now());
                        self.update_available = if self.updates_enabled {
                            update_checker::newer(tag.as_deref(), settings::current_version())
                        } else {
                            None
                        };
                    }
                    Err(e) => {
                        self.updates_error = Some(e);
                    }
                }
            }
            Event::RulesText { text, error } => {
                if let Some(err) = error {
                    self.rules_message = Some((err, true));
                } else if let Some(text) = text {
                    self.export_text = Some(ExportTextState { text });
                }
            }
        }
    }

    /// Documentation screenshots: give the demo chart a full minute of sample data so the
    /// filled area renders the way it does after a minute of polling. Normal runs start empty.
    fn seed_screenshot_demo_chart(&mut self) {
        if self.screenshot.is_none() || !settings::settings_file("demo-mode").exists() {
            return;
        }
        if !self.chart_down.is_empty() || !self.chart_up.is_empty() {
            return;
        }
        let mib = 1_048_576.0_f64;
        for index in 0..60 {
            let t = index as f64 / 59.0;
            self.chart_down.push_back((7.0 + 3.2 * (t * 2.4).sin().powi(2) + 1.8 * t) * mib);
            self.chart_up.push_back((0.7 + 0.35 * (t * 3.1 + 0.4).sin().abs()) * mib);
        }
    }

    /// After (re)connecting to the real service, stale demo data must not linger.
    fn reconnect_reset(&mut self) {
        self.rows.clear();
        self.overview_order.clear();
        self.chart_down.clear();
        self.chart_up.clear();
        self.seed_screenshot_demo_chart();
        self.selected_pid = None;
        self.ask = AskStatus::default();
        self.ask_panel_open = false;
        self.seen_alert_ids.clear();
        self.alerts_initialized = false;
        self.quota_used_up = None;
        self.history_loaded = false;
        self.rules_loaded = false;
        self.alerts_loaded = false;
        self.rules_pending = false;
        self.refresh_rules();
        if self.tab == Tab::History {
            self.request_history();
        }
    }

    fn apply_row_override(&mut self, change: Option<RowOverride>) {
        let Some(change) = change else { return };
        if let Some(row) = self.rows.iter_mut().find(|r| r.pid == change.pid) {
            if let Some(priority) = change.priority {
                row.priority = priority;
            }
            if let Some(blocked) = change.blocked {
                row.is_blocked = blocked;
            }
            if let Some((down, up)) = change.limits {
                row.accept_limits(down, up);
            }
            if change.priority.is_some() || change.blocked.is_some() || change.limits.is_some() {
                row.held_until = Some(chrono::Utc::now() + chrono::Duration::seconds(2));
            }
        }
    }

    fn apply_rules_data(&mut self, data: RulesData) {
        self.rules_pending = false;
        if data.rules_loaded {
            self.rules = data.rules;
            sort_rules_for_display(self.lang, &mut self.rules);
            if let Some(id) = self.selected_rule {
                if !self.rules.iter().any(|r| r.id == id) {
                    self.selected_rule = None;
                }
            }
        }
        for quota in data.quotas {
            self.quotas.insert(quota.rule_id, quota);
        }
        if data.alerts_loaded {
            self.alerts = data.alerts;
            sort_alerts_for_display(self.lang, &mut self.alerts);
            if let Some(id) = self.selected_alert {
                if !self.alerts.iter().any(|a| a.id == id) {
                    self.selected_alert = None;
                }
            }
        }
        self.rules_loaded = data.rules_loaded;
        self.alerts_loaded = data.alerts_loaded;
        if let Some(err) = data.error {
            self.rules_message = Some((err, true));
        }
    }

    fn handle_poll(&mut self, data: PollData) {
        let now = chrono::Utc::now();
        if let Some(status) = &data.status {
            self.active_rule_count = status.active_rules;
            self.stay_paused = status.stay_paused;
            self.last_status = Some(status.clone());
        }
        if let Some(snapshot) = &data.snapshot {
            self.total_down = snapshot.total_download_bytes_per_second;
            self.total_up = snapshot.total_upload_bytes_per_second;
            push_sample(&mut self.chart_down, snapshot.total_download_bytes_per_second as f64);
            push_sample(&mut self.chart_up, snapshot.total_upload_bytes_per_second as f64);
            let hold = self.rows.iter().any(|r| r.is_editing_limit);
            let previous_order: Vec<String> = if hold && !self.pin_overview {
                self.rows.iter().map(process_view::row_order_key).collect()
            } else {
                Vec::new()
            };
            ProcessRow::merge_poll(&mut self.rows, &snapshot.processes);
            if self.pin_overview {
                // Whole-overview pin: keep the base order (new apps at the bottom), pinned apps
                // still lead. The first poll after starting/reconnecting builds the base order
                // from the chosen column sort.
                if self.overview_order.is_empty() {
                    let no_pins = ProcessPins::default();
                    sort_rows(&mut self.rows, self.sort_column, self.sort_dir, false, &no_pins);
                    self.overview_order = self.rows.iter().map(process_view::row_order_key).collect();
                } else {
                    process_view::update_frozen_order(&mut self.overview_order, &self.rows);
                }
                process_view::sort_rows_frozen(&mut self.rows, &self.overview_order, &self.pins);
            } else if hold {
                // While a limit box is being edited, keep rows where they are (pinned apps still
                // lead) instead of letting the service's poll order shuffle them under the cursor.
                process_view::sort_rows_frozen(&mut self.rows, &previous_order, &self.pins);
            } else {
                sort_rows(&mut self.rows, self.sort_column, self.sort_dir, false, &self.pins);
            }
            self.active_apps = snapshot.processes.len() as i32;
            if let Some(pid) = self.selected_pid {
                if !self.rows.iter().any(|r| r.pid == pid) {
                    self.selected_pid = None;
                }
            }
        }
        if data.pc_limit_reply.is_some() {
            self.pc_card.report_reply(data.pc_limit_reply.as_deref());
        }
        if let Some(ask) = data.ask {
            self.apply_ask_status(ask);
        }
        if let Some(alerts) = data.alerts {
            self.recent_alert_count = alerts.len() as i32;
            let mut fresh: Vec<BandwidthAlertEvent> =
                alerts.iter().filter(|a| !self.seen_alert_ids.contains(&a.id)).cloned().collect();
            fresh.sort_by_key(|a| a.triggered_at);
            for alert in fresh {
                self.seen_alert_ids.insert(alert.id);
                if self.alerts_initialized && !alert.message.trim().is_empty() {
                    self.notice = Some(Notice {
                        title: text(self.lang, "Alert_BalloonTitle"),
                        body: alert.message.clone(),
                        warning: true,
                        shown_at: Instant::now(),
                    });
                }
            }
            if self.seen_alert_ids.len() > 1000 {
                let current: HashSet<Uuid> = alerts.iter().map(|a| a.id).collect();
                self.seen_alert_ids.retain(|id| current.contains(id));
            }
            self.alerts_initialized = true;
        }
        if let Some(quotas) = data.quotas {
            let used_up: HashSet<Uuid> = quotas.iter().filter(|q| q.is_exceeded).map(|q| q.rule_id).collect();
            if let Some(previous) = &self.quota_used_up {
                for quota in quotas.iter().filter(|q| q.is_exceeded && !previous.contains(&q.rule_id)) {
                    let key = match quota.action {
                        QuotaAction::Block => "Tray_QuotaBlocked_Body",
                        QuotaAction::Throttle => "Tray_QuotaThrottled_Body",
                        QuotaAction::WarnOnly => "Tray_QuotaWarned_Body",
                    };
                    self.notice = Some(Notice {
                        title: text(self.lang, "Tray_QuotaUsedUp_Title"),
                        body: tr(self.lang, key, &[&quota.process_name]),
                        warning: true,
                        shown_at: Instant::now(),
                    });
                }
            }
            self.quota_used_up = Some(used_up);
            for quota in quotas {
                self.quotas.insert(quota.rule_id, quota);
            }
        }
        for (pid, list) in &data.connections {
            if let Some(row) = self.rows.iter_mut().find(|r| r.pid == *pid && r.expanded) {
                let seconds = row.connections_read_at.map(|t| (now - t).num_milliseconds() as f64 / 1000.0);
                update_connections(&mut row.connections, list, seconds);
                row.connections_read_at = Some(now);
            }
        }
    }

    fn send_poll(&mut self) {
        self.poll_no = self.poll_no.wrapping_add(1);
        let expanded: Vec<u32> = self.rows.iter().filter(|r| r.expanded).map(|r| r.pid).collect();
        self.send(Job::Poll(PollRequest {
            poll_no: self.poll_no,
            expanded_pids: expanded,
            include_quotas: self.poll_no % 5 == 1,
        }));
    }

    pub fn history_export(&mut self, path: &std::path::Path) {
        match history::write_history_csv(path, &self.history_entries, self.history_showing_span.is_hourly(), ui::local_offset_seconds()) {
            Ok(()) => {
                self.history_message = Some((
                    tr(self.lang, "History_Exported", &[&self.history_entries.len().to_string(), &path.to_string_lossy()]),
                    false,
                ));
            }
            Err(e) => {
                self.history_message = Some((tr(self.lang, "History_ExportFailed", &[&e.to_string()]), true));
            }
        }
    }

    pub fn rules_error_prefix_for_alerts(&self) -> Option<String> {
        None
    }
}

fn push_sample(buffer: &mut VecDeque<f64>, value: f64) {
    buffer.push_back(value);
    while buffer.len() > 60 {
        buffer.pop_front();
    }
}

impl eframe::App for OnlApp {
    fn ui(&mut self, root: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = root.ctx().clone();

        // 1. Drain backend events.
        let mut events = Vec::new();
        while let Ok(event) = self.worker.rx.try_recv() {
            events.push(event);
        }
        for event in events {
            self.handle_event(event);
        }

        // Tray icon: refresh its tooltip and menu labels from the latest poll.
        self.update_tray_state();

        // 2. Timers: poll the service every second, re-check updates every six hours.
        let now = Instant::now();
        if now.duration_since(self.last_poll) >= Duration::from_millis(1000) {
            self.last_poll = now;
            self.send_poll();
        }
        if self.updates_enabled && now.duration_since(self.last_update_check) >= Duration::from_secs(6 * 3600) {
            self.last_update_check = now;
            self.request_update_check();
        }
        if let Some(notice) = &self.notice {
            if now.duration_since(notice.shown_at) > Duration::from_secs(9) {
                self.notice = None;
            }
        }
        if self.ask_answering {
            // Safety net: an answer that never got a reply shouldn't lock the buttons forever.
            // (AskAnswerError or the next Ask status clears this.)
            self.ask_answering = false;
        }

        // 3. Draw: header, status bar, then the central panel in the space between them.
        ui::draw_header(self, root);
        ui::draw_status_bar(self, root);
        let p = self.palette();
        egui::CentralPanel::default()
            .frame(Frame::new().fill(p.window).inner_margin(Margin::symmetric(16, 10)))
            .show(root, |ui| {
                ui::draw_admin_banner(self, ui);
                match self.tab {
                    Tab::Realtime => ui::realtime::show(self, ui),
                    Tab::Rules => ui::rules_tab::show(self, ui),
                    Tab::History => ui::history_tab::show(self, ui),
                    Tab::Settings => ui::settings_tab::show(self, ui),
                }
            });
        ui::dialogs::show(self, &ctx);

        self.drive_screenshots(&ctx);

        ctx.request_repaint_after(Duration::from_millis(200));
    }
}

impl OnlApp {
    /// Advances `OPENNETLIMIT_UI_SCREENSHOT`: each tab gets time to fill from a poll (2.5 s),
    /// then its frame is saved as PNG; after the last tab the window closes.
    fn drive_screenshots(&mut self, ctx: &egui::Context) {
        enum Step {
            Wait,
            Shot(std::path::PathBuf),
            Next,
            Done,
        }
        if self.screenshot.is_none() {
            return;
        }
        // Docs screenshots show the tabs, not an Ask mode overlay or startup notice.
        self.ask_panel_open = false;
        self.notice = None;
        let step = {
            let Some(run) = self.screenshot.as_mut() else {
                return;
            };
            let elapsed = run.step_started.elapsed();
            if !run.requested && elapsed >= Duration::from_millis(2500) {
                run.requested = true;
                Step::Shot(run.dir.join(SCREENSHOT_STEPS[run.index].file))
            } else if run.requested && elapsed >= Duration::from_millis(3100) {
                run.index += 1;
                if run.index >= SCREENSHOT_STEPS.len() {
                    Step::Done
                } else {
                    run.step_started = Instant::now();
                    run.requested = false;
                    Step::Next
                }
            } else {
                Step::Wait
            }
        };
        match step {
            Step::Wait => {}
            Step::Shot(path) => {
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                ctx.request_screenshot(move |image: std::sync::Arc<egui::ColorImage>| {
                    if let Err(error) = image::save_buffer(
                        &path,
                        image.as_raw(),
                        image.width() as u32,
                        image.height() as u32,
                        image::ColorType::Rgba8,
                    ) {
                        eprintln!("screenshot {} failed: {error}", path.display());
                    }
                });
                ctx.request_repaint();
            }
            Step::Next => {
                if let Some(run) = self.screenshot.as_ref() {
                    let tab = SCREENSHOT_STEPS[run.index].tab;
                    self.switch_tab(tab);
                    self.send_poll();
                }
            }
            Step::Done => {
                self.screenshot = None;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }
}
