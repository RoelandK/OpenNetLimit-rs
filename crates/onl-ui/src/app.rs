//! Application state, backend event handling and the eframe `App` implementation.

use crate::app_info::AppInfoCache;
use crate::engine_pause::paused_detail;
use crate::history::{self, HistoryEntry, ALL_PROCESSES};
use crate::hotkeys::{HotkeyAction, HotkeysConfig};
use crate::localization::{format as tr, text, Lang};
use crate::power_watch::TransferPowerWatch;
use crate::process_pins::ProcessPins;
use crate::process_view::{
    self, sort_rows, update_connections, PcLimitCard, ProcessRow, RowOverride, SortColumn, SortDirection,
};
use crate::rules_view::{
    sort_alerts_for_display, sort_rules_for_display, AlertDraft, DraftField, Msg, QuotaState, RuleDraft,
};
use crate::settings::{self, Theme};
use crate::single_instance::Guard;
use crate::speed::{self, RateDisplayUnit};
use crate::speed_window::{SpeedWindow, SpeedWindowContent};
use crate::toast::{Toast, ToastState};
use crate::ui;
use crate::ui::profiles_ui::ProfilesStateUi;
use crate::ui::service_settings_ui::ServiceSettingsUi;
use crate::ui::update_ui::UpdateUiState;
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

/// The Display card's unsaved choices in Settings; they take effect when Save is selected.
#[derive(Clone, Debug, PartialEq)]
pub struct SettingsDraft {
    pub theme: Theme,
    pub lang: Lang,
    pub speed_unit: RateDisplayUnit,
    /// The chosen text size in percent, or `None` to follow Windows' Accessibility text size.
    pub text_size: Option<u32>,
    pub speed_window_open: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Tab {
    #[default]
    Realtime,
    Rules,
    History,
    Settings,
    ConnectionLog,
}

impl Tab {
    pub const ALL: [Tab; 5] = [Tab::Realtime, Tab::Rules, Tab::History, Tab::Settings, Tab::ConnectionLog];
    pub fn label_key(self) -> &'static str {
        match self {
            Tab::Realtime => "Tab_Realtime",
            Tab::Rules => "Tab_Rules",
            Tab::History => "Tab_History",
            Tab::Settings => "Tab_Settings",
            Tab::ConnectionLog => "Tab_ConnectionLog",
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
    /// Which collapsible sections are open: Schedule, Connections, Networks, Data cap, Grouping.
    pub open_sections: [bool; 5],
}

impl RuleEditorState {
    pub fn new(original: Option<BandwidthRule>, unit: RateDisplayUnit) -> Self {
        let draft = match &original {
            Some(rule) => RuleDraft::from_rule_unit(rule, unit),
            None => RuleDraft::new_for_unit(unit),
        };
        Self { original, draft, error: None, open_sections: [false; 5] }
    }

    /// Opens the section that holds `field`, so a mistake in a closed section shows on save.
    pub fn open_section_for(&mut self, field: DraftField) {
        if let Some(section) = crate::rules_view::section_of_field(field) {
            self.open_sections[section.index()] = true;
        }
    }
}

#[derive(Clone, Debug)]
pub struct AlertEditorState {
    pub original: Option<BandwidthAlertRule>,
    pub draft: AlertDraft,
    pub error: Option<&'static str>,
}

impl AlertEditorState {
    pub fn new(original: Option<BandwidthAlertRule>, unit: RateDisplayUnit) -> Self {
        let draft = match &original {
            Some(alert) => AlertDraft::from_alert_unit(alert, unit),
            None => AlertDraft::new_for_unit(unit),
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
    /// The unit plain numbers in the two boxes are in (from Settings).
    pub rate_unit: RateDisplayUnit,
    /// The limits in force when the dialog opened, so an unchanged box keeps its exact bytes.
    pub original_down: i64,
    pub original_up: i64,
    pub include_lan: bool,
    pub shown_include_lan: bool,
    pub track_edits: bool,
    pub download_edited: bool,
    pub upload_edited: bool,
    pub error: Option<String>,
}

fn box_text_for(bytes: i64, unit: RateDisplayUnit) -> String {
    if bytes > 0 {
        speed::input_units_for_display(bytes, unit).to_string()
    } else {
        "0".into()
    }
}

impl SetLimitState {
    pub fn for_process(lang: Lang, pid: u32, process_name: &str, process_path: Option<&str>, services: &[String]) -> Self {
        Self::for_process_unit(lang, pid, process_name, process_path, services, RateDisplayUnit::BytesPerSecond, 0, 0)
    }

    pub fn for_process_unit(
        lang: Lang,
        pid: u32,
        process_name: &str,
        process_path: Option<&str>,
        services: &[String],
        unit: RateDisplayUnit,
        down: i64,
        up: i64,
    ) -> Self {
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
            download: box_text_for(down, unit),
            upload: box_text_for(up, unit),
            rate_unit: unit,
            original_down: down,
            original_up: up,
            include_lan: false,
            shown_include_lan: false,
            track_edits: false,
            download_edited: false,
            upload_edited: false,
            error: None,
        }
    }

    pub fn for_whole_pc(lang: Lang, current: &WholePcLimit) -> Self {
        Self::for_whole_pc_unit(lang, current, RateDisplayUnit::BytesPerSecond)
    }

    pub fn for_whole_pc_unit(lang: Lang, current: &WholePcLimit, unit: RateDisplayUnit) -> Self {
        Self {
            kind: SetLimitKind::WholePc,
            pid: None,
            process_name: String::new(),
            process_path: None,
            process_label: text(lang, "PcLimit_Scope"),
            services: Vec::new(),
            picked_service: 0,
            download: box_text_for(current.download_bytes_per_second, unit),
            upload: box_text_for(current.upload_bytes_per_second, unit),
            rate_unit: unit,
            original_down: current.download_bytes_per_second,
            original_up: current.upload_bytes_per_second,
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
    pub seen_overrun_keys: HashSet<String>,
    pub overruns_initialized: bool,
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

    // Connection log tab
    pub connection_log: crate::connection_log::ConnectionLogState,
    pub connection_log_req_id: u64,
    pub connection_log_pending: bool,
    pub connection_log_selected: HashSet<usize>,
    pub connection_log_days: i32,
    pub connection_log_view: crate::connection_log::ConnectionLogView,
    pub host_history: crate::host_history::HostHistoryState,
    pub host_history_req_id: u64,
    pub host_history_pending: bool,
    /// Connection quality settings, live latency and speed test results.
    pub quality: Option<QualityStatus>,
    pub quality_loading: bool,
    pub quality_saving: bool,
    pub quality_error: Option<String>,
    pub quality_saved_at: Option<Instant>,
    pub quality_latency_on: bool,
    pub quality_target_text: String,
    pub quality_schedule: SpeedTestSchedule,
    pub quality_base_url_text: String,
    pub quality_target_error: Option<String>,
    pub quality_base_url_error: Option<String>,
    pub latency_buckets: Vec<LatencyBucket>,
    pub latency_pending: bool,
    pub latency_req_id: u64,
    pub latency_loaded_span: Option<history::HistorySpan>,
    pub latency_error: Option<String>,
    /// New-app alerts status (toggle and recent first connections).
    pub new_app_status: Option<NewAppAlertsStatus>,
    pub new_app_pending: bool,
    pub new_app_saving: bool,
    pub new_app_message: Option<(String, bool)>,
    pub seen_new_app_ids: HashSet<Uuid>,
    pub new_app_initialized: bool,
    /// The global shortcut editor on the Settings tab.
    pub hotkey_pause_text: String,
    pub hotkey_show_text: String,
    pub hotkey_speeds_text: String,
    pub hotkey_message: Option<(String, bool)>,
    pub hotkey_errors: Vec<String>,
    /// The "Which process is using a port?" lookup dialog.
    pub port_lookup: crate::port_lookup::PortLookupState,
    /// Friendly names for IPv4/IPv6 addresses (`ip-names.json`).
    pub ip_names: crate::ip_names::IpNamesState,
    /// Advanced mode URL log toggle and entries (`advanced.json`, `traffic.db`).
    pub url_log: crate::url_log::UrlLogState,

    // Settings
    pub diagnostics_message: Option<(String, bool)>,
    pub diagnostics_detail: Option<String>,
    pub diagnostics_working: bool,
    /// How long history is kept, as the service answered `HISTORY`, and the Settings card's picks.
    pub history_retention: Option<HistoryRetentionStatus>,
    pub history_retention_draft: Option<HistoryRetention>,
    pub history_retention_req_id: u64,
    pub history_retention_pending: bool,
    pub history_retention_message: Option<(String, bool)>,
    pub updates_policy_disabled: bool,
    pub updates_enabled: bool,
    pub update_available: Option<update_checker::UpdateInfo>,
    pub updates_working: bool,
    pub updates_checked_at: Option<chrono::DateTime<chrono::Utc>>,
    pub updates_latest_tag: Option<String>,
    pub updates_error: Option<String>,
    /// Unsaved choices on the Settings tab's Display card, applied when Save is selected.
    pub settings_draft: SettingsDraft,
    pub settings_saved_message: Option<Instant>,
    /// Section list on the left of Settings: the active section and the last drawn top of each card.
    pub settings_active_section: usize,
    pub settings_tops: [f32; crate::ui::settings_tab::SECTION_COUNT],
    /// While a click on the section list is scrolling to its card, the clicked section stays
    /// highlighted instead of the one passing by under the scroll spy.
    pub settings_scroll_until: Option<Instant>,
    /// A tab chosen while Settings had unsaved changes; the modal asks whether to save them.
    pub pending_tab: Option<Tab>,
    /// The chosen speed unit (bytes/s or bits/s), used everywhere speeds show.
    pub speed_unit: RateDisplayUnit,
    /// The saved text size pick (None follows Windows' Accessibility text size).
    pub text_size_choice: Option<u32>,
    pub text_size_percent: u32,
    pub text_scale: f32,
    /// The small always-on-top "Speeds on top" window.
    pub speed_window_open: bool,
    speed_window: Option<SpeedWindow>,

    // Messages beside the tabs and app metadata (icons, Windows file descriptions)
    pub toast: ToastState,
    pub app_info: AppInfoCache,
    pub app_icons: HashMap<String, egui::TextureHandle>,
    /// Expanded app groups in the Applications list (group keys).
    pub expanded_groups: HashSet<String>,

    // Service-side features with UI: rule profiles, auto-pause / metered networks / backup,
    // power watch and the in-app updater.
    pub profiles_ui: ProfilesStateUi,
    pub service_settings: ServiceSettingsUi,
    pub power_watch: TransferPowerWatch,
    pub power_watch_dialog: Option<crate::power_watch::PowerWatchDialogState>,
    pub update_ui: UpdateUiState,

    // Dialogs / overlays
    pub set_limit: Option<SetLimitState>,
    pub wizard: Option<WizardState>,
    pub notice: Option<Notice>,
    /// Keeps this copy's single-instance mutex alive for the life of the window.
    _single_instance: Option<Guard>,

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
    ScreenshotStep { tab: Tab::ConnectionLog, file: "connection-log.png" },
];

struct ScreenshotRun {
    dir: std::path::PathBuf,
    index: usize,
    step_started: Instant,
    requested: bool,
}

impl OnlApp {
    pub fn new(cc: &eframe::CreationContext<'_>, guard: Option<Guard>) -> Self {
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
        let speed_unit = settings::load_speed_unit();
        let text_size_choice = settings::load_text_size_choice();
        let text_size_percent = settings::text_size_percent(text_size_choice, win_ffi::system_text_scale_percent());
        let text_scale = text_size_percent as f32 / 100.0;
        ui::apply_theme_scaled(ctx, theme, text_scale);
        let speed_window_open = settings::load_speed_window_open();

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
        let hotkeys = HotkeysConfig::load();
        let tray = crate::tray::Tray::start(worker_handle.tx.clone());
        if let Some(tray) = &tray {
            tray.set_hotkeys(hotkeys.clone());
        }
        // A copy launched as administrator takes over a power watch from the window it replaces.
        let hand_over = crate::ui::power_watch_ui::arguments_hand_over();
        let mut power_watch = TransferPowerWatch::for_main_window();
        if let Some(watch) = &hand_over {
            power_watch.take_over(watch.config.clone(), watch.armed);
        }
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
            seen_overrun_keys: HashSet::new(),
            overruns_initialized: false,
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
            connection_log: crate::connection_log::ConnectionLogState::new(),
            connection_log_req_id: 0,
            connection_log_pending: false,
            connection_log_selected: HashSet::new(),
            connection_log_days: 7,
            connection_log_view: crate::connection_log::ConnectionLogView::Events,
            host_history: crate::host_history::HostHistoryState::default(),
            host_history_req_id: 0,
            host_history_pending: false,
            quality: None,
            quality_loading: false,
            quality_saving: false,
            quality_error: None,
            quality_saved_at: None,
            quality_latency_on: false,
            quality_target_text: String::new(),
            quality_schedule: SpeedTestSchedule::Off,
            quality_base_url_text: String::new(),
            quality_target_error: None,
            quality_base_url_error: None,
            latency_buckets: Vec::new(),
            latency_pending: false,
            latency_req_id: 0,
            latency_loaded_span: None,
            latency_error: None,
            new_app_status: None,
            new_app_pending: false,
            new_app_saving: false,
            new_app_message: None,
            seen_new_app_ids: HashSet::new(),
            new_app_initialized: false,
            hotkey_pause_text: hotkeys.text(HotkeyAction::PauseResume),
            hotkey_show_text: hotkeys.text(HotkeyAction::ShowWindow),
            hotkey_speeds_text: hotkeys.text(HotkeyAction::SpeedsOnTop),
            hotkey_message: None,
            hotkey_errors: Vec::new(),
            port_lookup: crate::port_lookup::PortLookupState::default(),
            ip_names: crate::ip_names::IpNamesState::default(),
            url_log: crate::url_log::UrlLogState::default(),
            diagnostics_message: None,
            diagnostics_detail: None,
            diagnostics_working: false,
            history_retention: None,
            history_retention_draft: None,
            history_retention_req_id: 0,
            history_retention_pending: false,
            history_retention_message: None,
            updates_policy_disabled: policy_disabled,
            updates_enabled,
            update_available,
            updates_working: false,
            updates_checked_at: state.checked_at,
            updates_latest_tag: state.latest_tag.clone(),
            updates_error: None,
            settings_draft: SettingsDraft {
                theme,
                lang,
                speed_unit,
                text_size: text_size_choice,
                speed_window_open,
            },
            settings_saved_message: None,
            settings_active_section: 0,
            settings_tops: [0.0; crate::ui::settings_tab::SECTION_COUNT],
            settings_scroll_until: None,
            pending_tab: None,
            speed_unit,
            text_size_choice,
            text_size_percent,
            text_scale,
            speed_window_open,
            speed_window: None,
            toast: ToastState::default(),
            app_info: AppInfoCache::new(),
            app_icons: HashMap::new(),
            expanded_groups: HashSet::new(),
            profiles_ui: ProfilesStateUi::default(),
            service_settings: ServiceSettingsUi::default(),
            power_watch,
            power_watch_dialog: None,
            update_ui: UpdateUiState::default(),
            set_limit: None,
            // A power watch taken over from an elevated restart skips the wizard, as upstream does.
            wizard: if settings::is_first_run() && hand_over.is_none() {
                Some(WizardState::default())
            } else {
                None
            },
            notice: None,
            _single_instance: guard,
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
        let content = app.speed_window_content();
        app.speed_window = Some(SpeedWindow::start(content));
        if app.speed_window_open {
            if let Some(window) = &app.speed_window {
                window.set_visible(true);
            }
        }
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
        let extra: Vec<String> = self
            .power_watch
            .hand_over()
            .map(|watch| watch.to_arguments())
            .unwrap_or_default();
        if win_ffi::relaunch_as_admin_with_extra(&extra) {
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
        let down = speed::format_rate(self.total_down, self.speed_unit);
        let up = speed::format_rate(self.total_up, self.speed_unit);
        let tip = tray::tooltip_with_speeds(lang, connected, paused, running, limits, Some((&down, &up)));
        let can_control = self.can_control_engine();
        let state = TrayMenuState {
            tooltip: tip,
            show_label: text(lang, "Tray_Show"),
            pause_label: text(lang, "Tray_Pause"),
            resume_label: text(lang, "Tray_Resume"),
            stay_label: text(lang, "Tray_StayPaused"),
            exit_label: text(lang, "Tray_Exit"),
            speeds_label: text(lang, "Tray_SpeedsOnTop"),
            can_pause: can_control,
            can_stay: can_control && paused,
            paused,
            stay_checked: self.stay_paused,
            speeds_checked: self.speed_window_open,
        };
        tray.set_state(state);
    }

    /// What the small always-on-top speed window shows: the current speeds in the chosen unit
    /// and colors from the current theme.
    pub fn speed_window_content(&self) -> SpeedWindowContent {
        let p = self.palette();
        let color = |c: egui::Color32| (c.r(), c.g(), c.b());
        SpeedWindowContent {
            down: speed::format_rate(self.total_down, self.speed_unit),
            up: speed::format_rate(self.total_up, self.speed_unit),
            background: color(p.panel),
            text_color: color(p.text),
            download: color(p.download),
            upload: color(p.upload),
            visible: self.speed_window_open,
        }
    }

    /// Shows, hides and remembers the "Speeds on top" window.
    pub fn set_speed_window_open(&mut self, open: bool) {
        self.speed_window_open = open;
        settings::save_speed_window_open(open);
        if let Some(window) = &self.speed_window {
            window.update(self.speed_window_content());
            window.set_visible(open);
        }
    }

    fn sync_speed_window(&mut self) {
        if self.speed_window_open {
            if let Some(window) = &self.speed_window {
                window.update(self.speed_window_content());
            }
        }
    }

    /// Changes the speed unit everywhere speeds show: cards, chart, table, rules, dialogs, tray
    /// tooltip and the speeds window. Saved for the next start.
    pub fn set_speed_unit(&mut self, unit: RateDisplayUnit) {
        self.speed_unit = unit;
        settings::save_speed_unit(unit);
        for row in self.rows.iter_mut() {
            row.apply_speed_unit(unit);
        }
        self.sync_speed_window();
    }

    fn recompute_text_scale(&mut self, ctx: &egui::Context) {
        let windows_percent = win_ffi::system_text_scale_percent();
        self.text_size_percent = settings::text_size_percent(self.text_size_choice, windows_percent);
        self.text_scale = self.text_size_percent as f32 / 100.0;
        ui::apply_theme_scaled(ctx, self.theme, self.text_scale);
    }

    /// Refreshes the Display and history-retention cards' drafts from the settings in force.
    pub fn reset_settings_draft(&mut self) {
        self.settings_draft = SettingsDraft {
            theme: self.theme,
            lang: self.lang,
            speed_unit: self.speed_unit,
            text_size: self.text_size_choice,
            speed_window_open: self.speed_window_open,
        };
        self.settings_saved_message = None;
        self.history_retention_draft = self.history_retention_current();
        self.history_retention_message = None;
    }

    /// Whether lists that come from the service should show data (connected, or demo sample data).
    pub fn list_connected(&self) -> bool {
        self.backend.mode != Mode::Connecting
    }

    pub fn request_connection_log(&mut self) {
        if self.connection_log_pending {
            return;
        }
        self.connection_log_pending = true;
        self.connection_log_req_id = self.connection_log_req_id.wrapping_add(1);
        let days = self.connection_log_days;
        self.send(Job::ConnectionLog { id: self.connection_log_req_id, days });
    }

    pub fn request_host_history(&mut self) {
        if self.host_history_pending {
            return;
        }
        self.host_history_pending = true;
        self.host_history.loading = true;
        self.host_history_req_id = self.host_history_req_id.wrapping_add(1);
        let days = self.connection_log_days;
        self.send(Job::HostHistory { id: self.host_history_req_id, days });
    }

    pub fn request_quality(&mut self) {
        if self.quality_loading {
            return;
        }
        self.quality_loading = true;
        self.send(Job::QualityRead);
    }

    fn apply_quality_status(&mut self, status: QualityStatus) {
        self.quality_latency_on = status.settings.latency_monitoring;
        self.quality_target_text = status.settings.ping_target.clone().unwrap_or_default();
        self.quality_schedule = status.settings.speed_test_schedule;
        self.quality_base_url_text = status.settings.speed_test_base_url.clone().unwrap_or_default();
        self.quality_target_error = None;
        self.quality_base_url_error = None;
        self.quality = Some(status);
    }

    pub fn save_quality_draft(&mut self) {
        if self.quality_saving {
            return;
        }
        let target = onl_core::models::normalize_ping_target(&self.quality_target_text);
        let base_url = onl_core::models::normalize_speed_test_base_url(&self.quality_base_url_text);
        self.quality_target_error = target.as_ref().err().cloned();
        self.quality_base_url_error = base_url.as_ref().err().cloned();
        let (Ok(target), Ok(base_url)) = (target, base_url) else {
            return;
        };
        let change = QualitySettingsChange {
            latency_monitoring: Some(self.quality_latency_on),
            ping_target: Some(target.unwrap_or_default()),
            speed_test_schedule: Some(self.quality_schedule),
            speed_test_base_url: Some(base_url.unwrap_or_default()),
        };
        self.quality_saving = true;
        self.quality_saved_at = None;
        self.quality_error = None;
        self.send(Job::QualitySave { change });
    }

    pub fn start_speed_test(&mut self) {
        self.quality_error = None;
        self.send(Job::SpeedTestStart);
    }

    pub fn request_latency_history(&mut self) {
        if self.latency_pending {
            return;
        }
        self.latency_pending = true;
        self.latency_req_id = self.latency_req_id.wrapping_add(1);
        self.latency_loaded_span = Some(self.history_span);
        let hours = self.history_span.days() * 24;
        self.send(Job::LatencyHistory { id: self.latency_req_id, hours });
    }

    pub fn request_new_app_alerts(&mut self) {
        if self.new_app_pending {
            return;
        }
        self.new_app_pending = true;
        self.send(Job::NewAppAlertsRead);
    }

    fn apply_new_app_alerts_status(&mut self, status: NewAppAlertsStatus) {
        if self.new_app_initialized {
            let mut fresh: Vec<NewAppEvent> = status
                .events
                .iter()
                .filter(|event| !self.seen_new_app_ids.contains(&event.id))
                .cloned()
                .collect();
            fresh.sort_by_key(|event| event.first_seen_at);
            if status.enabled {
                for event in fresh {
                    let body = if event.process_name.trim().is_empty() {
                        event.message.clone()
                    } else {
                        tr(self.lang, "Alert_NewAppBody", &[&event.process_name])
                    };
                    if !body.trim().is_empty() {
                        self.set_notice(Notice {
                            title: text(self.lang, "Alert_NewAppTitle"),
                            body,
                            warning: false,
                            shown_at: Instant::now(),
                        });
                    }
                }
            }
        }
        for event in &status.events {
            self.seen_new_app_ids.insert(event.id);
        }
        self.new_app_initialized = true;
        self.new_app_status = Some(status);
    }

    pub fn save_new_app_alerts(&mut self, enabled: bool) {
        if self.new_app_saving {
            return;
        }
        self.new_app_saving = true;
        self.new_app_message = None;
        if let Some(status) = &mut self.new_app_status {
            status.enabled = enabled;
        }
        self.send(Job::NewAppAlertsSave { enabled });
    }

    pub fn save_hotkeys(&mut self) {
        let mut config = HotkeysConfig::default();
        let entries = [
            (HotkeyAction::PauseResume, self.hotkey_pause_text.as_str()),
            (HotkeyAction::ShowWindow, self.hotkey_show_text.as_str()),
            (HotkeyAction::SpeedsOnTop, self.hotkey_speeds_text.as_str()),
        ];
        for (action, value) in entries {
            if config.set_text(action, value).is_err() {
                self.hotkey_message = Some((text(self.lang, "Settings_ShortcutsInvalid").to_string(), true));
                return;
            }
        }
        if let Err(error) = config.save() {
            self.hotkey_message = Some((
                tr(self.lang, "Settings_ShortcutsFailed", &[&error]),
                true,
            ));
            return;
        }
        self.hotkey_pause_text = config.text(HotkeyAction::PauseResume);
        self.hotkey_show_text = config.text(HotkeyAction::ShowWindow);
        self.hotkey_speeds_text = config.text(HotkeyAction::SpeedsOnTop);
        self.hotkey_message = Some((text(self.lang, "Settings_ShortcutsSaved").to_string(), false));
        self.hotkey_errors.clear();
        if let Some(tray) = &self.tray {
            tray.set_hotkeys(config);
        }
    }

    pub fn reset_hotkeys_to_defaults(&mut self) {
        let defaults = HotkeysConfig::default();
        self.hotkey_pause_text = defaults.text(HotkeyAction::PauseResume);
        self.hotkey_show_text = defaults.text(HotkeyAction::ShowWindow);
        self.hotkey_speeds_text = defaults.text(HotkeyAction::SpeedsOnTop);
        self.hotkey_message = None;
        self.hotkey_errors.clear();
    }

    pub fn open_ip_names(&mut self) {
        self.ip_names.open = true;
        self.request_ip_names();
    }

    pub fn request_ip_names(&mut self) {
        if self.ip_names.pending {
            return;
        }
        self.ip_names.pending = true;
        self.ip_names.loading = true;
        self.ip_names.error = None;
        self.send(Job::IpNamesRead);
    }

    pub fn save_ip_name(&mut self, ip: String, name: String) {
        if self.ip_names.pending {
            return;
        }
        self.ip_names.pending = true;
        self.ip_names.error = None;
        self.ip_names.message = None;
        self.ip_names.form_error = None;
        self.send(Job::IpNamesSet { ip, name });
    }

    pub fn request_connection_tab(&mut self) {
        match self.connection_log_view {
            crate::connection_log::ConnectionLogView::Hosts => self.request_host_history(),
            crate::connection_log::ConnectionLogView::Urls => self.request_url_log(),
            crate::connection_log::ConnectionLogView::Events => self.request_connection_log(),
        }
    }

    pub fn request_url_log(&mut self) {
        if self.url_log.pending {
            return;
        }
        self.url_log.pending = true;
        self.url_log.loading = true;
        self.url_log.req_id = self.url_log.req_id.wrapping_add(1);
        self.url_log.error = None;
        self.send(Job::UrlLogRead { id: self.url_log.req_id });
    }

    pub fn set_url_logging(&mut self, enabled: bool) {
        self.url_log.enabled = enabled;
        self.url_log.message = None;
        self.url_log.error = None;
        self.send(Job::UrlLogSettingsSave { enabled });
    }

    pub fn clear_url_log(&mut self) {
        self.url_log.message = None;
        self.send(Job::UrlLogClear);
    }

    /// Empties the connection log list only; the service keeps its own log.
    pub fn clear_connection_log(&mut self) {
        self.connection_log.clear();
        self.connection_log_selected.clear();
    }

    /// Copies the selected rows (or every visible row when none are selected) as TSV text.
    pub fn copy_connection_log(&mut self, ctx: &egui::Context, selected_indices: &[usize]) {
        let selected_rows: Vec<crate::connection_log::ConnectionLogRow> = self
            .connection_log
            .entries
            .iter()
            .enumerate()
            .filter(|(index, _)| selected_indices.contains(index))
            .map(|(_, row)| row.clone())
            .collect();
        let count = if selected_rows.is_empty() {
            self.connection_log.visible(self.lang).len()
        } else {
            selected_rows.len()
        };
        let text = self.connection_log.build_copy_text(
            if selected_rows.is_empty() { None } else { Some(&selected_rows) },
            self.lang,
        );
        if text.is_empty() {
            return;
        }
        ctx.copy_text(text);
        self.connection_log.report_copied(self.lang, count);
        let message = self.connection_log.status_message.clone().unwrap_or_default();
        self.show_toast(message, false, false);
    }

    /// What the Settings card shows as the retention in force: `HISTORY` when read, else the
    /// days reported by the service status.
    pub fn history_retention_current(&self) -> Option<HistoryRetention> {
        let (hourly, daily) = match &self.last_status {
            Some(status) => (Some(status.stats_hourly_retention_days), Some(status.stats_retention_days)),
            None => (None, None),
        };
        crate::history_retention::current_retention(self.history_retention.as_ref(), hourly, daily)
    }

    pub fn request_history_retention(&mut self) {
        if self.history_retention_pending {
            return;
        }
        self.history_retention_pending = true;
        self.history_retention_req_id = self.history_retention_req_id.wrapping_add(1);
        self.send(Job::HistoryRetentionRead { id: self.history_retention_req_id });
    }

    /// Sends the Settings card's retention picks to the service when they differ from what's set.
    pub fn save_history_retention(&mut self) {
        let Some(served) = self.history_retention.as_ref().map(|s| s.retention()) else {
            return;
        };
        let Some(draft) = self.history_retention_draft else {
            return;
        };
        let change = crate::history_retention::change_between(served, draft);
        if change.is_empty() || self.history_retention_pending {
            return;
        }
        self.history_retention_pending = true;
        self.history_retention_req_id = self.history_retention_req_id.wrapping_add(1);
        self.send(Job::SaveHistoryRetention { id: self.history_retention_req_id, change });
    }

    /// Applies the Display card's choices (Save): theme, language, speed units, text size and the
    /// speeds window, each saved for the next start.
    pub fn apply_settings_draft(&mut self) {
        let draft = self.settings_draft.clone();
        if draft.theme != self.theme {
            self.theme = draft.theme;
            Theme::save(self.theme);
            if let Some(ctx) = &self.edit_ctx {
                ui::apply_theme_scaled(ctx, self.theme, self.text_scale);
            }
        }
        if draft.lang != self.lang {
            self.set_language(draft.lang);
        }
        if draft.speed_unit != self.speed_unit {
            self.set_speed_unit(draft.speed_unit);
        }
        if draft.text_size != self.text_size_choice {
            self.text_size_choice = draft.text_size;
            settings::save_text_size_choice(draft.text_size);
            if let Some(ctx) = self.edit_ctx.clone() {
                self.recompute_text_scale(&ctx);
            }
        }
        if draft.speed_window_open != self.speed_window_open {
            self.set_speed_window_open(draft.speed_window_open);
        }
        self.settings_saved_message = Some(Instant::now());
        let message = text(self.lang, "Notice_SettingsSaved");
        self.toast.show(Toast::info(message), Instant::now());
        self.save_history_retention();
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
            return Some(
                paused_detail(self.lang, status)
                    .unwrap_or_else(|| text(self.lang, "Status_Paused_Detail")),
            );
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
            ui::apply_theme_scaled(ctx, self.theme, self.text_scale);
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

    /// Whether the Settings tab has edits that would be lost by leaving without saving.
    pub fn has_unsaved_settings(&self) -> bool {
        let applied = SettingsDraft {
            theme: self.theme,
            lang: self.lang,
            speed_unit: self.speed_unit,
            text_size: self.text_size_choice,
            speed_window_open: self.speed_window_open,
        };
        let display_dirty = self.settings_draft != applied;
        let retention_dirty = !self.history_retention_pending
            && match (self.history_retention_draft, self.history_retention_current()) {
                (Some(draft), Some(current)) => draft != current,
                _ => false,
            };
        display_dirty || retention_dirty
    }

    /// Leaves Settings for another tab after the unsaved-changes prompt: saving the draft first
    /// (Yes) or throwing the edits away (No).
    pub fn leave_settings_to(&mut self, tab: Tab, save: bool) {
        self.pending_tab = None;
        if save {
            self.apply_settings_draft();
        } else {
            self.reset_settings_draft();
        }
        self.perform_tab_switch(tab);
    }

    pub fn switch_tab(&mut self, tab: Tab) {
        if self.tab == tab {
            return;
        }
        if self.tab == Tab::Settings
            && self.has_unsaved_settings()
            && self.screenshot.is_none()
            && self.pending_tab.is_none()
        {
            self.pending_tab = Some(tab);
            return;
        }
        self.pending_tab = None;
        self.perform_tab_switch(tab);
    }

    fn perform_tab_switch(&mut self, tab: Tab) {
        self.tab = tab;
        match tab {
            Tab::Rules => {
                self.refresh_rules();
                self.request_profiles();
            }
            Tab::History => {
                self.request_history();
                self.request_latency_history();
            }
            Tab::Settings => {
                self.reset_settings_draft();
                self.request_history_retention();
                self.request_service_management();
                self.request_profiles();
                self.request_quality();
                self.request_new_app_alerts();
                self.request_url_log();
            }
            Tab::ConnectionLog => self.request_connection_tab(),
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
        self.set_limit = Some(SetLimitState::for_process_unit(
            self.lang,
            row.pid,
            &row.process_name,
            row.process_path.as_deref(),
            services,
            self.speed_unit,
            row.down_limit,
            row.up_limit,
        ));
    }

    pub fn open_pc_limit_dialog(&mut self) {
        if !self.can_edit() {
            return;
        }
        self.set_limit = Some(SetLimitState::for_whole_pc_unit(self.lang, &self.pc_card.limit, self.speed_unit));
    }

    /// Puts a toast beside the tabs.
    pub(crate) fn show_toast(&mut self, message: String, is_error: bool, has_undo: bool) {
        let mut toast = if is_error { Toast::error(message) } else { Toast::info(message) };
        toast.has_undo = has_undo && !is_error;
        self.toast.show(toast, Instant::now());
    }

    /// Shows the in-app notice and its tray balloon.
    pub(crate) fn set_notice(&mut self, notice: Notice) {
        if let Some(tray) = &self.tray {
            tray.show_balloon(&notice.title, &notice.body, notice.warning);
        }
        self.notice = Some(notice);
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
                    self.connection_log.reset();
                    self.connection_log_pending = false;
                    self.connection_log_req_id = self.connection_log_req_id.wrapping_add(1);
                    self.connection_log_selected.clear();
                    self.host_history.reset();
                    self.host_history_pending = false;
                    self.host_history_req_id = self.host_history_req_id.wrapping_add(1);
                    self.quality = None;
                    self.quality_loading = false;
                    self.quality_saving = false;
                    self.latency_buckets.clear();
                    self.latency_pending = false;
                    self.latency_loaded_span = None;
                    self.new_app_status = None;
                    self.new_app_pending = false;
                    self.new_app_saving = false;
                    self.new_app_message = None;
                    self.new_app_initialized = false;
                    self.seen_new_app_ids.clear();
                    self.ip_names.reset();
                    self.url_log.reset();
                    self.url_log.req_id = self.url_log.req_id.wrapping_add(1);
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
            Event::ConnectionLog { id, entries } => {
                if id != self.connection_log_req_id {
                    return;
                }
                self.connection_log_pending = false;
                if let Some(entries) = entries {
                    // Keep the user's selected rows selected across refreshes, even when new rows
                    // appear at the top and shift the indexes.
                    let selected_rows: Vec<crate::connection_log::ConnectionLogRow> = self
                        .connection_log_selected
                        .iter()
                        .filter_map(|index| self.connection_log.entries.get(*index).cloned())
                        .collect();
                    self.connection_log.load_entries(entries);
                    self.connection_log_selected = selected_rows
                        .iter()
                        .filter_map(|row| self.connection_log.entries.iter().position(|r| r == row))
                        .collect();
                }
            }
            Event::HostHistory { id, rows, error } => {
                if id != self.host_history_req_id {
                    return;
                }
                self.host_history_pending = false;
                self.host_history.loading = false;
                match rows {
                    Some(rows) => {
                        self.host_history.rows = rows;
                        self.host_history.loaded = true;
                        self.host_history.error = None;
                    }
                    None => self.host_history.error = error,
                }
            }
            Event::Quality { status, error } => {
                self.quality_loading = false;
                match status {
                    Some(status) => {
                        self.apply_quality_status(status);
                        self.quality_error = None;
                    }
                    None => self.quality_error = error,
                }
            }
            Event::QualitySaved { reply } => {
                self.quality_saving = false;
                match reply {
                    Some(reply) => match serde_json::from_str::<QualityStatus>(&reply) {
                        Ok(status) => {
                            self.apply_quality_status(status);
                            self.quality_saved_at = Some(Instant::now());
                            self.quality_error = None;
                        }
                        Err(_) => {
                            self.quality_error = Some(
                                crate::actions::error_msg(Some(&reply))
                                    .map(|msg| msg.resolve(self.lang))
                                    .unwrap_or_else(|| text(self.lang, "Quality_Unavailable").to_string()),
                            );
                        }
                    },
                    None => self.quality_error = Some(text(self.lang, "Quality_Unavailable").to_string()),
                }
            }
            Event::SpeedTestStarted { reply } => match reply {
                Some(raw) => {
                    if serde_json::from_str::<serde_json::Value>(&raw)
                        .ok()
                        .and_then(|value| value.get("started").and_then(|v| v.as_bool()))
                        .is_some()
                    {
                        self.quality_error = None;
                        self.request_quality();
                    } else {
                        self.quality_error = Some(
                            crate::actions::error_msg(Some(&raw))
                                .map(|msg| msg.resolve(self.lang))
                                .unwrap_or_else(|| text(self.lang, "Quality_Unavailable").to_string()),
                        );
                    }
                }
                None => self.quality_error = Some(text(self.lang, "Quality_Unavailable").to_string()),
            },
            Event::LatencyHistory { id, buckets, error } => {
                if id != self.latency_req_id {
                    return;
                }
                self.latency_pending = false;
                match buckets {
                    Some(buckets) => {
                        self.latency_buckets = buckets;
                        self.latency_error = None;
                    }
                    None => self.latency_error = error,
                }
            }
            Event::NewAppAlerts { status, error } => {
                self.new_app_pending = false;
                match status {
                    Some(status) => self.apply_new_app_alerts_status(status),
                    None => {
                        self.new_app_message = Some((
                            error.unwrap_or_else(|| text(self.lang, "Settings_NewAppAlertsFailed").to_string()),
                            true,
                        ));
                    }
                }
            }
            Event::NewAppAlertsSaved { reply } => {
                self.new_app_saving = false;
                match reply
                    .as_deref()
                    .and_then(|raw| serde_json::from_str::<NewAppAlertsStatus>(raw).ok())
                {
                    Some(status) => {
                        self.apply_new_app_alerts_status(status);
                        self.new_app_message = Some((text(self.lang, "Settings_NewAppAlertsSaved").to_string(), false));
                    }
                    None => {
                        let detail = reply
                            .as_deref()
                            .and_then(|raw| crate::actions::error_msg(Some(raw)))
                            .map(|msg| msg.resolve(self.lang))
                            .unwrap_or_else(|| text(self.lang, "Settings_NewAppAlertsFailed").to_string());
                        self.new_app_message = Some((detail, true));
                        self.request_new_app_alerts();
                    }
                }
            }
            Event::IpNames { status, error } => {
                self.ip_names.pending = false;
                self.ip_names.loading = false;
                match status {
                    Some(status) => self.ip_names.apply_status(status),
                    None => {
                        self.ip_names.error = Some(
                            error.unwrap_or_else(|| text(self.lang, "IpNames_Unavailable").to_string()),
                        );
                    }
                }
            }
            Event::IpNamesSaved { reply } => {
                match reply
                    .as_deref()
                    .and_then(|raw| serde_json::from_str::<IpNamesStatus>(raw).ok())
                {
                    Some(status) => {
                        self.ip_names.apply_status(status);
                        self.ip_names.message = Some((text(self.lang, "IpNames_Saved").to_string(), false));
                        self.ip_names.ip_text.clear();
                        self.ip_names.name_text.clear();
                        self.ip_names.form_error = None;
                    }
                    None => {
                        let detail = reply
                            .as_deref()
                            .and_then(|raw| crate::actions::error_msg(Some(raw)))
                            .map(|msg| msg.resolve(self.lang))
                            .unwrap_or_else(|| text(self.lang, "IpNames_Unavailable").to_string());
                        self.ip_names.pending = false;
                        self.ip_names.error = Some(detail);
                    }
                }
            }
            Event::UrlLog { id, status, error } => {
                if id != self.url_log.req_id {
                    return;
                }
                self.url_log.pending = false;
                self.url_log.loading = false;
                match status {
                    Some(status) => self.url_log.apply_status(status),
                    None => {
                        self.url_log.error = Some(
                            error.unwrap_or_else(|| text(self.lang, "UrlLog_Unavailable").to_string()),
                        );
                    }
                }
            }
            Event::UrlLogSettingsSaved { reply } => {
                match reply
                    .as_deref()
                    .and_then(|raw| serde_json::from_str::<UrlLogSettings>(raw).ok())
                {
                    Some(settings) => {
                        self.url_log.enabled = settings.url_logging;
                        self.url_log.message = Some((text(self.lang, "UrlLog_Saved").to_string(), false));
                        self.url_log.error = None;
                    }
                    None => {
                        let detail = reply
                            .as_deref()
                            .and_then(|raw| crate::actions::error_msg(Some(raw)))
                            .map(|msg| msg.resolve(self.lang))
                            .unwrap_or_else(|| text(self.lang, "UrlLog_Unavailable").to_string());
                        self.url_log.message = Some((detail, true));
                    }
                }
            }
            Event::UrlLogCleared { reply } => {
                let cleared = reply
                    .as_deref()
                    .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
                    .and_then(|value| value.get("cleared").and_then(|v| v.as_bool()))
                    .unwrap_or(false);
                if cleared {
                    self.url_log.entries.clear();
                    self.url_log.message = Some((text(self.lang, "UrlLog_Cleared").to_string(), false));
                    self.url_log.error = None;
                } else {
                    let detail = reply
                        .as_deref()
                        .and_then(|raw| crate::actions::error_msg(Some(raw)))
                        .map(|msg| msg.resolve(self.lang))
                        .unwrap_or_else(|| text(self.lang, "UrlLog_Unavailable").to_string());
                    self.url_log.message = Some((detail, true));
                }
            }
            Event::Ports { rows, error } => {
                self.port_lookup.loading = false;
                match rows {
                    Some(rows) => {
                        self.port_lookup.rows = rows;
                        self.port_lookup.loaded = true;
                        self.port_lookup.error = None;
                    }
                    None => self.port_lookup.error = error,
                }
            }
            Event::HistoryRetentionRead { id, reply } => {
                if id != self.history_retention_req_id {
                    return;
                }
                self.history_retention_pending = false;
                match crate::history_retention::status_from_reply(self.lang, reply.as_deref()) {
                    Ok(status) => {
                        self.history_retention_draft = Some(status.retention());
                        self.history_retention = Some(status);
                    }
                    Err(_) => {
                        // A service from before there was a choice knows no HISTORY; the card
                        // says "Not known" and stays read-only instead of showing an error.
                        self.history_retention = None;
                        self.history_retention_draft = self.history_retention_current();
                    }
                }
            }
            Event::HistoryRetentionSaved { id, reply } => {
                if id != self.history_retention_req_id {
                    return;
                }
                self.history_retention_pending = false;
                let previous = self.history_retention.as_ref().map(|s| s.retention());
                match crate::history_retention::saved_from_reply(self.lang, reply.as_deref()) {
                    Ok(result) => {
                        let before = result.status.previous.or(previous);
                        let kept = result.status.retention();
                        let next_cleanup = result.status.next_cleanup_at;
                        self.history_retention = Some(result.status);
                        self.history_retention_draft = Some(kept);
                        let (message, is_error) = if let Some(not_saved) = result.not_saved {
                            (not_saved, true)
                        } else if let (Some(before), Some(next)) = (before, next_cleanup) {
                            match crate::history_retention::removal_notice(self.lang, kept, before, next) {
                                Some(warning) => (warning, false),
                                None => (text(self.lang, "History_Saved"), false),
                            }
                        } else {
                            (text(self.lang, "History_Saved"), false)
                        };
                        self.history_retention_message = Some((message.clone(), is_error));
                        self.show_toast(message, is_error, false);
                    }
                    Err(error) => {
                        self.history_retention_message = Some((error.clone(), true));
                        self.show_toast(error, true, false);
                    }
                }
            }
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
                let text_msg = msg.resolve(self.lang);
                self.rules_message = Some((msg, is_error));
                self.show_toast(text_msg, is_error, false);
            }
            Event::RulesChanged { msg, is_error, reload: _ } => {
                let had_pending_undo = self.pending_undo.is_some();
                let was_restore_undo = msg.key == "Setup_RestoreUndone";
                let text_msg = msg.resolve(self.lang);
                self.rules_message = Some((msg, is_error));
                if self.pending_undo.is_some() {
                    if is_error {
                        self.pending_undo = None;
                    } else {
                        self.undo = self.pending_undo.take();
                    }
                }
                // A deleted rule or alert offers Undo beside the tabs until it's used or covered.
                let has_undo = !is_error && had_pending_undo && self.undo.is_some();
                self.show_toast(text_msg, is_error, has_undo);
                if was_restore_undo {
                    self.request_service_management();
                    self.request_profiles();
                }
            }
            Event::AppOutcome { outcome, row } => {
                self.apply_row_override(row);
                if !outcome.is_error || !outcome.is_sentinel() {
                    let is_error = outcome.is_error;
                    let text_msg = outcome.msg.resolve(self.lang);
                    self.limit_message = Some((outcome.msg, is_error));
                    self.show_toast(text_msg, is_error, false);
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
                self.set_notice(Notice {
                    title: notice.resolve_title(lang),
                    body: notice.body.clone(),
                    warning: notice.is_warning,
                    shown_at: Instant::now(),
                });
                if let Some(status) = status {
                    self.stay_paused = status.stay_paused;
                    self.active_rule_count = status.active_rules;
                    self.on_profile_status(&status);
                    self.last_status = Some(status);
                }
            }
            Event::Diagnostics { message, detail, is_error } => {
                self.diagnostics_working = false;
                self.diagnostics_message = Some((message.resolve(self.lang), is_error));
                if !is_error {
                    if let Some(path) = &detail {
                        win_ffi::show_in_folder(path);
                    }
                }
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
                    let msg = err.resolve(self.lang);
                    self.rules_message = Some((err, true));
                    self.show_toast(msg, true, false);
                } else if let Some(text) = text {
                    self.export_text = Some(ExportTextState { text });
                }
            }
            Event::Profiles { result } => self.handle_profiles(result),
            Event::ProfileCommandDone { result, toast } => self.handle_profile_command_done(result, toast),
            Event::Management { auto_pause, auto_pause_error, metered, metered_error } => {
                self.handle_management(auto_pause, auto_pause_error, metered, metered_error)
            }
            Event::AutoPauseSaved { result } => self.handle_auto_pause_saved(result),
            Event::MeteredSaved { result } => self.handle_metered_saved(result),
            Event::BackupSaved { result } => self.handle_backup_saved(result),
            Event::RestorePreview { path, file_name, result } => {
                self.handle_restore_preview(path, file_name, result)
            }
            Event::RestoreDone { file_name, result, before_backup } => {
                self.handle_restore_done(file_name, result, before_backup)
            }
            Event::UpdateReleaseNotes { result } => self.handle_release_notes(result),
            Event::UpdateInstallProgress { progress } => self.handle_update_progress(progress),
            Event::UpdateInstallDone { outcome } => self.handle_update_done(outcome),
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
        self.seen_overrun_keys.clear();
        self.overruns_initialized = false;
        self.quota_used_up = None;
        self.history_loaded = false;
        self.connection_log.reset();
        self.connection_log_pending = false;
        self.connection_log_req_id = self.connection_log_req_id.wrapping_add(1);
        self.connection_log_selected.clear();
        self.host_history.reset();
        self.host_history_pending = false;
        self.host_history_req_id = self.host_history_req_id.wrapping_add(1);
        self.quality = None;
        self.quality_loading = false;
        self.quality_saving = false;
        self.quality_error = None;
        self.quality_saved_at = None;
        self.latency_buckets.clear();
        self.latency_pending = false;
        self.latency_req_id = self.latency_req_id.wrapping_add(1);
        self.latency_loaded_span = None;
        self.latency_error = None;
        self.new_app_status = None;
        self.new_app_pending = false;
        self.new_app_saving = false;
        self.new_app_message = None;
        self.new_app_initialized = false;
        self.seen_new_app_ids.clear();
        self.ip_names.reset();
        self.url_log.reset();
        self.url_log.req_id = self.url_log.req_id.wrapping_add(1);
        self.history_retention = None;
        self.history_retention_draft = None;
        self.history_retention_pending = false;
        self.history_retention_req_id = self.history_retention_req_id.wrapping_add(1);
        self.history_retention_message = None;
        self.rules_loaded = false;
        self.alerts_loaded = false;
        self.rules_pending = false;
        self.profiles_ui.reset();
        self.service_settings.reset();
        self.refresh_rules();
        if self.tab == Tab::Rules {
            self.request_profiles();
        }
        if self.tab == Tab::History {
            self.request_history();
            self.request_latency_history();
        } else if self.tab == Tab::ConnectionLog {
            self.request_connection_tab();
        } else if self.tab == Tab::Settings {
            self.history_retention_draft = self.history_retention_current();
            self.request_history_retention();
            self.request_quality();
            self.request_new_app_alerts();
            self.request_url_log();
        }
        if self.tab == Tab::Settings {
            self.request_service_management();
            self.request_profiles();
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
            let reported_overruns = status.limit_overruns.clone();
            self.last_status = Some(status.clone());
            self.on_profile_status(status);
            let fresh = crate::overrun::observe_overruns(
                &reported_overruns,
                &mut self.seen_overrun_keys,
                &mut self.overruns_initialized,
                data.from_demo,
            );
            for overrun in fresh {
                let (title, body) = crate::overrun::notice_text(self.lang, &overrun, self.speed_unit);
                self.set_notice(Notice {
                    title: title.clone(),
                    body: body.clone(),
                    warning: true,
                    shown_at: Instant::now(),
                });
                let toast = Toast::info(format!("{title}: {body}")).with_detail(body);
                self.toast.show(toast, Instant::now());
            }
        }
        if let Some(snapshot) = &data.snapshot {
            self.total_down = snapshot.total_download_bytes_per_second;
            self.total_up = snapshot.total_upload_bytes_per_second;
            push_sample(&mut self.chart_down, snapshot.total_download_bytes_per_second as f64);
            push_sample(&mut self.chart_up, snapshot.total_upload_bytes_per_second as f64);
            crate::ui::power_watch_ui::on_poll(self, &snapshot.processes);
            let hold = self.rows.iter().any(|r| r.is_editing_limit);
            let previous_order: Vec<String> = if hold && !self.pin_overview {
                self.rows.iter().map(process_view::row_order_key).collect()
            } else {
                Vec::new()
            };
            ProcessRow::merge_poll(&mut self.rows, &snapshot.processes);
            for row in self.rows.iter_mut() {
                row.apply_speed_unit(self.speed_unit);
            }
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
                    self.set_notice(Notice {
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
            if let Some(previous) = self.quota_used_up.clone() {
                for quota in quotas.iter().filter(|q| q.is_exceeded && !previous.contains(&q.rule_id)) {
                    let key = match quota.action {
                        QuotaAction::Block => "Tray_QuotaBlocked_Body",
                        QuotaAction::Throttle => "Tray_QuotaThrottled_Body",
                        QuotaAction::WarnOnly => "Tray_QuotaWarned_Body",
                    };
                    self.set_notice(Notice {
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
        if let Some(tray) = &self.tray {
            let toggled = tray.take_speed_window_toggle();
            let hotkey_errors = tray.take_hotkey_errors();
            if !hotkey_errors.is_empty() {
                self.hotkey_errors = hotkey_errors;
            }
            if toggled {
                let open = !self.speed_window_open;
                self.set_speed_window_open(open);
                self.settings_draft.speed_window_open = open;
            }
        }
        self.update_tray_state();
        self.sync_speed_window();
        // App names and icons arrive from the background reader; paint again when they do.
        if self.app_info.poll() {
            ctx.request_repaint();
        }
        // A launch as administrator asks this non-elevated window to close and take over.
        if crate::single_instance::exit_requested() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }

        // 2. Timers: poll the service every second, re-check updates every six hours.
        let now = Instant::now();
        self.toast.tick(now, self.undo.is_some());
        if now.duration_since(self.last_poll) >= Duration::from_millis(1000) {
            self.last_poll = now;
            self.send_poll();
            if self.poll_no % 2 == 0 {
                self.request_new_app_alerts();
            }
            if self.tab == Tab::ConnectionLog {
                self.request_connection_tab();
            }
            if self.tab == Tab::History && self.latency_loaded_span != Some(self.history_span) {
                self.request_latency_history();
            }
            if self.quality.as_ref().is_some_and(|quality| quality.speed_test_running) {
                self.request_quality();
            }
        }
        if self.updates_enabled && now.duration_since(self.last_update_check) >= Duration::from_secs(6 * 3600) {
            self.last_update_check = now;
            self.request_update_check();
        }
        // While the speeds window is open its text is refreshed on each poll; drop old textures
        // for apps no longer running only when they pile up.
        if self.app_icons.len() > 512 {
            let live: HashSet<String> = self
                .rows
                .iter()
                .filter_map(|r| r.process_path.as_ref().map(|p| p.to_ascii_lowercase()))
                .collect();
            self.app_icons.retain(|k, _| live.contains(k));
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
                    Tab::ConnectionLog => ui::connection_log_tab::show(self, ui),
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
