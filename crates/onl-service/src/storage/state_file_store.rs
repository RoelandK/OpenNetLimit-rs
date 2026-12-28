//! Persistent state files under the service data directory, mirroring
//! `Storage/StateFileStore.cs`: rules, alerts, whole-PC limit, Ask mode, quota usage, the
//! stay-paused marker, and the multi-source `last-error.txt`.

use crate::control::ControlPlaneState;
use crate::logging;
use crate::storage::data_folder_access;
use chrono::{NaiveDate, Utc};
use onl_core::ipc::{service_problem_kinds, ServiceProblem};
use onl_core::models::{
    AskStatus, AutoPauseConfig, HistoryRetention, HistoryRetentionChange, MeteredNetworks,
    ProfileTriggers, ProfilesState, QuotaPeriod, WholePcLimit,
};
use onl_engine::clock::monotonic_ms;
use onl_engine::rules::{
    AskGate, BandwidthAlertTracker, QuotaTracker, RuleEngine, SavedQuota,
};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

const SHARING_VIOLATION_OS_ERROR: i32 = 32;
const QUOTA_SAVE_EVERY_MS: i64 = 60_000;
const SHARING_RETRY_DELAYS_MS: [u64; 4] = [200, 500, 1000, 2000];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackedFileKind {
    Rules,
    Alerts,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrackedFileState {
    pub load_failed: bool,
    pub copy_kept: bool,
    pub changed: bool,
}

struct TrackedFile {
    path: PathBuf,
    error_key: &'static str,
    load_failed: bool,
    copy_kept: bool,
    changed: bool,
}

struct TrackedFiles {
    rules: TrackedFile,
    alerts: TrackedFile,
}

impl TrackedFiles {
    fn get(&self, kind: TrackedFileKind) -> &TrackedFile {
        match kind {
            TrackedFileKind::Rules => &self.rules,
            TrackedFileKind::Alerts => &self.alerts,
        }
    }

    fn get_mut(&mut self, kind: TrackedFileKind) -> &mut TrackedFile {
        match kind {
            TrackedFileKind::Rules => &mut self.rules,
            TrackedFileKind::Alerts => &mut self.alerts,
        }
    }
}

#[derive(Default)]
struct QuotaSaveState {
    last_quota_save_ms: Option<i64>,
    last_quota_json: Option<String>,
    last_saved_used_up: Option<String>,
}

/// File-backed service state. All writes are atomic (temp file + rename) where the original
/// used temp + move.
pub struct StateFileStore {
    data_dir: PathBuf,
    control_plane: Arc<ControlPlaneState>,
    save_lock: Mutex<()>,
    quota_save_lock: Mutex<QuotaSaveState>,
    last_error_lock: Mutex<Vec<(String, String)>>,
    tracked: Mutex<TrackedFiles>,
    rules_path: PathBuf,
    alerts_path: PathBuf,
    stats_db_path: PathBuf,
    last_error_path: PathBuf,
    stay_paused_path: PathBuf,
    pc_limit_path: PathBuf,
    history_path: PathBuf,
    ask_mode_path: PathBuf,
    quotas_path: PathBuf,
    auto_pause_path: PathBuf,
    profiles_path: PathBuf,
    metered_networks_path: PathBuf,
    may_load: RwLock<Arc<dyn Fn(&Path) -> bool + Send + Sync>>,
    unread: Mutex<Vec<PathBuf>>,
    saved_ask_mode: Mutex<AskModeFile>,
}

impl StateFileStore {
    pub fn new(data_dir: impl Into<PathBuf>, control_plane: Arc<ControlPlaneState>) -> Self {
        let data_dir = data_dir.into();
        let rules_path = data_dir.join("rules.json");
        let alerts_path = data_dir.join("alerts.json");
        Self {
            stats_db_path: data_dir.join("traffic.db"),
            last_error_path: data_dir.join("last-error.txt"),
            stay_paused_path: data_dir.join("paused"),
            pc_limit_path: data_dir.join("pc-limit.json"),
            history_path: data_dir.join("history.json"),
            ask_mode_path: data_dir.join("ask-mode.json"),
            quotas_path: data_dir.join("quotas.json"),
            auto_pause_path: data_dir.join("auto-pause.json"),
            profiles_path: data_dir.join("profiles.json"),
            metered_networks_path: data_dir.join("metered-networks.json"),
            may_load: RwLock::new(Arc::new(|_| true)),
            unread: Mutex::new(Vec::new()),
            saved_ask_mode: Mutex::new(AskModeFile::default()),
            tracked: Mutex::new(TrackedFiles {
                rules: TrackedFile {
                    path: rules_path.clone(),
                    error_key: "rules",
                    load_failed: false,
                    copy_kept: false,
                    changed: false,
                },
                alerts: TrackedFile {
                    path: alerts_path.clone(),
                    error_key: "alerts",
                    load_failed: false,
                    copy_kept: false,
                    changed: false,
                },
            }),
            data_dir,
            control_plane,
            save_lock: Mutex::new(()),
            quota_save_lock: Mutex::new(QuotaSaveState::default()),
            last_error_lock: Mutex::new(Vec::new()),
            rules_path,
            alerts_path,
        }
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }
    pub fn rules_path(&self) -> &Path {
        &self.rules_path
    }
    pub fn alerts_path(&self) -> &Path {
        &self.alerts_path
    }
    pub fn stats_db_path(&self) -> &Path {
        &self.stats_db_path
    }
    pub fn last_error_path(&self) -> &Path {
        &self.last_error_path
    }
    pub fn stay_paused_path(&self) -> &Path {
        &self.stay_paused_path
    }
    pub fn pc_limit_path(&self) -> &Path {
        &self.pc_limit_path
    }
    pub fn ask_mode_path(&self) -> &Path {
        &self.ask_mode_path
    }
    pub fn quotas_path(&self) -> &Path {
        &self.quotas_path
    }
    pub fn history_path(&self) -> &Path {
        &self.history_path
    }
    pub fn auto_pause_path(&self) -> &Path {
        &self.auto_pause_path
    }
    pub fn profiles_path(&self) -> &Path {
        &self.profiles_path
    }
    pub fn metered_networks_path(&self) -> &Path {
        &self.metered_networks_path
    }

    // ---- Data folder access ----

    /// Locks the data folder so only SYSTEM and administrators can change files in it, and sets
    /// files another account left there aside as `*.untrusted`. Returns the warnings for the log.
    /// Without administrator rights this does nothing and files are judged by themselves.
    pub fn secure_data_folder(&self) -> Vec<String> {
        let state = data_folder_access::secure(&self.data_dir);
        {
            let mut slot = self.may_load.write();
            let may_load = state.may_load.clone();
            *slot = may_load;
        }
        for warning in &state.warnings {
            logging::warn(format!("{warning}"));
        }
        state.warnings
    }

    /// Whether a state file was written by the service or an administrator.
    pub fn may_load(&self, path: &Path) -> bool {
        (self.may_load.read())(path)
    }

    /// None when `path` may be loaded, otherwise the message refusing it.
    fn untrusted_refusal(&self, path: &Path) -> Option<String> {
        if path.exists() && !self.may_load(path) {
            Some(format!(
                "Another account of this PC made or could change {}, so it isn't used. Delete it, then restart the OpenNetLimit-RS service.",
                path.display()
            ))
        } else {
            None
        }
    }

    fn mark_unread(&self, path: &Path) {
        let mut unread = self.unread.lock();
        if !unread.iter().any(|p| p == path) {
            unread.push(path.to_path_buf());
        }
    }

    fn mark_read(&self, path: &Path) {
        self.unread.lock().retain(|p| p != path);
    }

    /// Loads `auto-pause.json`. A file that can't be read or used records the problem and
    /// leaves the default (enabled, empty list) in force until saved over.
    pub fn load_auto_pause_config(&self) -> AutoPauseConfig {
        if !self.auto_pause_path.exists() {
            return AutoPauseConfig::default();
        }
        let result = match self.untrusted_refusal(&self.auto_pause_path) {
            Some(message) => Err(message),
            None => self
                .read_all_text_with_sharing_retry(&self.auto_pause_path)
                .map_err(|e| e.to_string())
                .and_then(|raw| AutoPauseConfig::parse_json(&raw)),
        };
        match result {
            Ok(parsed) => {
                logging::info(format!(
                    "Loaded auto-pause watchlist ({} processes, enabled={})",
                    parsed.processes.len(),
                    parsed.enabled
                ));
                parsed
            }
            Err(message) => {
                logging::error(format!(
                    "Failed to load auto-pause watchlist from {}; using empty list: {message}",
                    self.auto_pause_path.display()
                ));
                self.record_last_error(
                    "auto-pause",
                    &format!("Failed to load the auto-pause watchlist: {message}"),
                );
                self.mark_unread(&self.auto_pause_path);
                AutoPauseConfig::default()
            }
        }
    }

    pub fn save_auto_pause_config(
        &self,
        config: AutoPauseConfig,
        apply_in_memory: impl FnOnce(AutoPauseConfig),
    ) -> AutoPauseConfig {
        let normalized = config.normalized();
        let _save_guard = self.save_lock.lock();
        apply_in_memory(normalized.clone());
        self.write_typed_state(
            &self.auto_pause_path,
            "auto-pause",
            &normalized,
            "Auto-pause watchlist is active but wasn't saved, so a restart will lose it",
        );
        normalized
    }

    /// Loads `profiles.json`. A file that can't be read or used records the problem and leaves the
    /// Default profile in force until saved over.
    pub fn load_profiles(&self) -> ProfilesState {
        if !self.profiles_path.exists() {
            return ProfilesState::default();
        }
        let result = match self.untrusted_refusal(&self.profiles_path) {
            Some(message) => Err(message),
            None => self
                .read_all_text_with_sharing_retry(&self.profiles_path)
                .map_err(|e| e.to_string())
                .and_then(|raw| ProfilesState::try_parse_json(&raw)),
        };
        match result {
            Ok(parsed) => {
                logging::info(format!(
                    "Loaded {} profiles (active: {})",
                    parsed.profiles.len(),
                    parsed.active_profile
                ));
                parsed
            }
            Err(message) => {
                logging::error(format!(
                    "Failed to load profiles from {}; using Default profile: {message}",
                    self.profiles_path.display()
                ));
                self.record_last_error("profiles", &format!("Failed to load profiles: {message}"));
                self.mark_unread(&self.profiles_path);
                ProfilesState::default()
            }
        }
    }

    pub fn save_profiles(
        &self,
        state: ProfilesState,
        apply_in_memory: impl FnOnce(ProfilesState),
    ) -> ProfilesState {
        let normalized = state.normalized();
        let _save_guard = self.save_lock.lock();
        apply_in_memory(normalized.clone());
        self.write_typed_state(
            &self.profiles_path,
            "profiles",
            &normalized,
            "Profile changes are active but weren't saved, so a restart will lose them",
        );
        normalized
    }

    /// Loads `metered-networks.json`. A file that can't be read or used records the problem and
    /// goes by what Windows says alone until saved over.
    pub fn load_metered_networks(&self) -> MeteredNetworks {
        if !self.metered_networks_path.exists() {
            return MeteredNetworks::default();
        }
        let result = match self.untrusted_refusal(&self.metered_networks_path) {
            Some(message) => Err(message),
            None => self
                .read_all_text_with_sharing_retry(&self.metered_networks_path)
                .map_err(|e| e.to_string())
                .and_then(|raw| MeteredNetworks::parse(&raw)),
        };
        match result {
            Ok(networks) => {
                logging::info(format!(
                    "{} networks count as metered because the user said so",
                    networks.names.len()
                ));
                networks
            }
            Err(message) => {
                logging::error(format!(
                    "Failed to load the networks that count as metered from {}; going by Windows alone: {message}",
                    self.metered_networks_path.display()
                ));
                self.record_last_error(
                    "metered-networks",
                    &format!(
                        "Failed to load the networks you set as metered, so only what Windows says counts until they're set again: {message}"
                    ),
                );
                self.mark_unread(&self.metered_networks_path);
                MeteredNetworks::default()
            }
        }
    }

    pub fn save_metered_networks(
        &self,
        networks: MeteredNetworks,
        apply_in_memory: impl FnOnce(MeteredNetworks),
    ) -> MeteredNetworks {
        let normalized = networks.normalized();
        let _save_guard = self.save_lock.lock();
        apply_in_memory(normalized.clone());
        self.write_typed_state(
            &self.metered_networks_path,
            "metered-networks",
            &normalized,
            "The networks that count as metered changed but weren't saved, so a restart will lose that",
        );
        normalized
    }

    fn write_typed_state<T: Serialize>(
        &self,
        path: &Path,
        key: &str,
        value: &T,
        failure: &str,
    ) {
        let temp = with_suffix(path, ".tmp");
        let result = (|| -> io::Result<()> {
            std::fs::create_dir_all(&self.data_dir)?;
            let json = serde_json::to_string_pretty(value)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
            std::fs::write(&temp, json)?;
            std::fs::rename(&temp, path)?;
            Ok(())
        })();
        match result {
            Ok(()) => {
                self.mark_read(path);
                self.clear_last_error(Some(key));
                self.control_plane.save_problems().saved(key);
            }
            Err(e) => {
                logging::error(format!("Failed to save {key} to {}: {e}", path.display()));
                let message = e.to_string();
                self.record_last_error(key, &format!("{failure}: {message}"));
                self.control_plane.save_problems().failed(
                    key,
                    ServiceProblem::of(
                        service_problem_kinds::CHANGE,
                        Some(&path.display().to_string()),
                        &message,
                    ),
                );
            }
        }
    }

    /// The first setting file that didn't load and hasn't been saved over since, if any.
    pub fn unread_file(&self) -> Option<PathBuf> {
        if let Some(path) = self.unread.lock().first() {
            return Some(path.clone());
        }
        let tracked = self.tracked.lock();
        if tracked.rules.load_failed {
            return Some(tracked.rules.path.clone());
        }
        if tracked.alerts.load_failed {
            return Some(tracked.alerts.path.clone());
        }
        None
    }

    pub fn tracked_state(&self, kind: TrackedFileKind) -> TrackedFileState {
        let tracked = self.tracked.lock();
        let file = tracked.get(kind);
        TrackedFileState {
            load_failed: file.load_failed,
            copy_kept: file.copy_kept,
            changed: file.changed,
        }
    }

    pub fn ensure_data_directory(&self) {
        if let Err(e) = std::fs::create_dir_all(&self.data_dir) {
            logging::warn(format!("Could not create data directory {}: {e}", self.data_dir.display()));
        }
    }

    // ---- Rules / alerts ----

    /// Loads `rules.json` into `rule_engine`. A read or parse failure records `last-error.txt`
    /// and marks the rules unreadable, keeping a copy before refusing any change.
    pub fn load_rules(&self, rule_engine: &RuleEngine) -> bool {
        let path = self.rules_path.clone();
        let refusal = self.untrusted_refusal(&path);
        let result = match refusal {
            Some(message) => Err(message),
            None => run_with_sharing_retry_message(|| {
                rule_engine.load_rules(&path).map_err(|e| e.0)
            }),
        };
        match result {
            Ok(()) => {
                self.mark_read(&path);
                true
            }
            Err(message) => {
                logging::error(format!("Failed to load rules from {}: {message}", path.display()));
                self.record_last_error("rules", &format!("Failed to load rules: {message}"));
                self.mark_unread(&path);
                self.mark_load_failed(TrackedFileKind::Rules);
                false
            }
        }
    }

    pub fn load_alerts(&self, alert_tracker: &BandwidthAlertTracker) -> bool {
        let path = self.alerts_path.clone();
        let refusal = self.untrusted_refusal(&path);
        let result = match refusal {
            Some(message) => Err(message),
            None => run_with_sharing_retry_message(|| alert_tracker.load_rules(&path)),
        };
        match result {
            Ok(()) => {
                self.mark_read(&path);
                true
            }
            Err(message) => {
                logging::error(format!("Failed to load alert rules from {}: {message}", path.display()));
                self.record_last_error("alerts", &format!("Failed to load alert rules: {message}"));
                self.mark_unread(&path);
                self.mark_load_failed(TrackedFileKind::Alerts);
                false
            }
        }
    }

    pub fn save_rules<F>(&self, what: &str, at_stop: bool, save: F)
    where
        F: FnOnce(&Path) -> Result<(), String>,
    {
        self.save_tracked(TrackedFileKind::Rules, what, at_stop, save);
    }

    pub fn save_alerts<F>(&self, what: &str, at_stop: bool, save: F)
    where
        F: FnOnce(&Path) -> Result<(), String>,
    {
        self.save_tracked(TrackedFileKind::Alerts, what, at_stop, save);
    }

    /// Saves a tracked file, preserving an unreadable file first. Mirrors `SaveTracked`.
    pub fn save_tracked<F>(&self, kind: TrackedFileKind, what: &str, at_stop: bool, save: F)
    where
        F: FnOnce(&Path) -> Result<(), String>,
    {
        let _save_guard = self.save_lock.lock();
        let (path, error_key, copy_kept);
        {
            let mut tracked = self.tracked.lock();
            let file = tracked.get_mut(kind);
            if !at_stop {
                file.changed = true;
            }
            if file.load_failed {
                if !file.changed {
                    return;
                }
                if !file.copy_kept {
                    file.copy_kept = keep_unreadable(&file.path);
                }
                if !file.copy_kept {
                    logging::error(format!(
                        "The {what} weren't saved: {} didn't load and no copy of it could be kept",
                        file.path.display()
                    ));
                    let path = file.path.clone();
                    self.control_plane.save_problems().failed(
                        file.error_key,
                        ServiceProblem::of(
                            service_problem_kinds::CHANGE,
                            Some(&path.display().to_string()),
                            &format!("{} didn't load and no copy of it could be kept", path.display()),
                        ),
                    );
                    return;
                }
            }
            path = file.path.clone();
            error_key = file.error_key;
            copy_kept = file.copy_kept;
        }
        match save(&path) {
            Ok(()) => {
                let mut tracked = self.tracked.lock();
                let file = tracked.get_mut(kind);
                file.load_failed = false;
                file.copy_kept = copy_kept;
                drop(tracked);
                self.mark_read(&path);
                self.clear_last_error(Some(error_key));
                self.control_plane.save_problems().saved(error_key);
            }
            Err(e) => {
                logging::error(format!("Failed to save {what} to {}: {e}", path.display()));
                self.control_plane.save_problems().failed(
                    error_key,
                    ServiceProblem::of(
                        service_problem_kinds::CHANGE,
                        Some(&path.display().to_string()),
                        &e,
                    ),
                );
            }
        }
    }

    // ---- Whole-PC limit ----

    pub fn load_pc_limit(&self) -> WholePcLimit {
        if !self.pc_limit_path.exists() {
            return WholePcLimit::OFF;
        }
        let result = match self.untrusted_refusal(&self.pc_limit_path) {
            Some(message) => Err(message),
            None => self
                .read_all_text_with_sharing_retry(&self.pc_limit_path)
                .map_err(|e| e.to_string())
                .and_then(|text| WholePcLimit::parse(&text)),
        };
        match result {
            Ok(limit) => limit,
            Err(problem) => {
                logging::error(format!(
                    "Failed to load the whole-PC limit from {}; starting without one: {problem}",
                    self.pc_limit_path.display()
                ));
                self.mark_unread(&self.pc_limit_path);
                self.record_last_error(
                    "pc-limit",
                    &format!(
                        "Failed to load the whole-PC limit, so it's off until it's set again: {problem}"
                    ),
                );
                WholePcLimit::OFF
            }
        }
    }

    /// Computes `limit = update(get_current())`, refuses a negative limit, applies it and saves
    /// it atomically. A save failure is recorded and reported in `last-error.txt` while the
    /// applied limit is still returned, matching the original.
    pub fn update_pc_limit<G, U, A>(
        &self,
        get_current: G,
        update: U,
        apply: A,
    ) -> Result<WholePcLimit, String>
    where
        G: FnOnce() -> WholePcLimit,
        U: FnOnce(WholePcLimit) -> WholePcLimit,
        A: FnOnce(WholePcLimit),
    {
        let _save_guard = self.save_lock.lock();
        let limit = update(get_current());
        if let Some(problem) = limit.problem() {
            return Err(problem.to_string());
        }
        apply(limit);
        let temp = with_suffix(&self.pc_limit_path, ".tmp");
        let write_result = (|| -> io::Result<()> {
            if let Some(dir) = self.pc_limit_path.parent() {
                if !dir.as_os_str().is_empty() {
                    std::fs::create_dir_all(dir)?;
                }
            }
            let json = serde_json::to_string_pretty(&limit)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
            std::fs::write(&temp, json)?;
            std::fs::rename(&temp, &self.pc_limit_path)?;
            Ok(())
        })();
        match write_result {
            Ok(()) => {
                self.mark_read(&self.pc_limit_path);
                self.clear_last_error(Some("pc-limit"));
                self.control_plane.save_problems().saved("pc-limit");
            }
            Err(e) => {
                logging::error(format!(
                    "Failed to save the whole-PC limit to {}: {e}",
                    self.pc_limit_path.display()
                ));
                self.record_last_error(
                    "pc-limit",
                    &format!(
                        "The whole-PC limit is in effect but wasn't saved, so a restart will lose it: {e}"
                    ),
                );
                self.control_plane.save_problems().failed(
                    "pc-limit",
                    ServiceProblem::of(
                        service_problem_kinds::CHANGE,
                        Some(&self.pc_limit_path.display().to_string()),
                        &e.to_string(),
                    ),
                );
            }
        }
        Ok(limit)
    }

    // ---- Ask mode ----

    /// Why Ask mode can't be turned on, or `None` when it can.
    pub fn ask_mode_refusal(&self) -> Option<String> {
        if let Some(refused) = self.control_plane.changes_refused() {
            return Some(refused);
        }
        let _save_guard = self.save_lock.lock();
        let tracked = self.tracked.lock();
        if tracked.rules.load_failed {
            Some(format!(
                "{} didn't load, so no rule names any app and Ask mode would hold every one. Fix the file and restart the OpenNetLimit-RS service, or add a rule first.",
                self.rules_path.display()
            ))
        } else {
            None
        }
    }

    /// Reads `ask-mode.json` and turns Ask mode on when it was saved on and not refused.
    /// Returns whether Ask mode was turned on.
    pub fn load_ask_mode(&self, ask_gate: Option<&AskGate>) -> bool {
        if !self.ask_mode_path.exists() {
            return false;
        }
        let Some(gate) = ask_gate else {
            return false;
        };
        let parsed = match self.untrusted_refusal(&self.ask_mode_path) {
            Some(message) => Err(message),
            None => self
                .read_all_text_with_sharing_retry(&self.ask_mode_path)
                .map_err(|e| e.to_string())
                .and_then(|text| {
                    serde_json::from_str::<Option<AskModeFile>>(&text)
                        .map_err(|e| format!("invalid JSON: {e}"))
                        .map(|file| file)
                })
                .and_then(|file| file.ok_or_else(|| "the file holds no setting".to_string())),
        };
        match parsed {
            Ok(file) => {
                *self.saved_ask_mode.lock() = file.clone();
                if !file.enabled {
                    return false;
                }
                if let Some(refused) = self.ask_mode_refusal() {
                    logging::warn(format!("Ask mode stays off this time: {refused}"));
                    return false;
                }
                gate.set_enabled(true);
                true
            }
            Err(message) => {
                logging::error(format!(
                    "Failed to read Ask mode from {}; it's off: {message}",
                    self.ask_mode_path.display()
                ));
                self.mark_unread(&self.ask_mode_path);
                self.record_last_error(
                    "ask-mode",
                    &format!(
                        "Failed to read whether Ask mode was on, so it's off until it's turned on again: {message}"
                    ),
                );
                false
            }
        }
    }

    /// What Ask mode is set to, whether or not a metered connection has it on just now.
    pub fn saved_ask_mode(&self) -> AskModeFile {
        self.saved_ask_mode.lock().clone()
    }

    pub fn save_ask_mode(&self, gate: &AskGate, enabled: bool) -> AskStatus {
        let ask_when_metered = self.saved_ask_mode.lock().ask_when_metered;
        self.save_ask_mode_file(gate, AskModeFile {
            enabled,
            ask_when_metered,
        })
    }

    /// Saves "Also ask on metered connections" alone (1.3.1), keeping the on/off switch as it is.
    pub fn save_ask_when_metered(&self, gate: &AskGate, on: bool) -> AskStatus {
        let enabled = self.saved_ask_mode.lock().enabled;
        self.save_ask_mode_file(gate, AskModeFile {
            enabled,
            ask_when_metered: on,
        })
    }

    /// Saves both Ask mode settings, turning the gate on or off as `enabled` says.
    pub fn save_ask_mode_file(&self, gate: &AskGate, file: AskModeFile) -> AskStatus {
        let _save_guard = self.save_lock.lock();
        gate.set_enabled(file.enabled);
        gate.set_ask_when_metered(file.ask_when_metered);
        let temp = with_suffix(&self.ask_mode_path, ".tmp");
        let result = (|| -> io::Result<()> {
            if let Some(dir) = self.ask_mode_path.parent() {
                if !dir.as_os_str().is_empty() {
                    std::fs::create_dir_all(dir)?;
                }
            }
            let json = serde_json::to_string_pretty(&file)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
            std::fs::write(&temp, json)?;
            std::fs::rename(&temp, &self.ask_mode_path)?;
            Ok(())
        })();
        match result {
            Ok(()) => {
                *self.saved_ask_mode.lock() = file.clone();
                self.mark_read(&self.ask_mode_path);
                self.clear_last_error(Some("ask-mode"));
                self.control_plane.save_problems().saved("ask-mode");
            }
            Err(e) => {
                logging::error(format!("Failed to save Ask mode to {}: {e}", self.ask_mode_path.display()));
                self.record_last_error(
                    "ask-mode",
                    &format!(
                        "Ask mode is {} but that wasn't saved, so a restart will lose it: {e}",
                        if file.enabled { "on" } else { "off" }
                    ),
                );
                self.control_plane.save_problems().failed(
                    "ask-mode",
                    ServiceProblem::of(
                        service_problem_kinds::CHANGE,
                        Some(&self.ask_mode_path.display().to_string()),
                        &e.to_string(),
                    ),
                );
            }
        }
        gate.status()
    }

    // ---- History retention ----

    /// How long history is kept. With no file it's what every version before this did. One that
    /// can't be read keeps everything instead: what the owner chose isn't known, and a shorter
    /// guess would remove history for good.
    pub fn load_history_retention(&self) -> HistoryRetention {
        if !self.history_path.exists() {
            return HistoryRetention::DEFAULT;
        }
        let result = match self.untrusted_refusal(&self.history_path) {
            Some(message) => Err(message),
            None => self
                .read_all_text_with_sharing_retry(&self.history_path)
                .map_err(|e| e.to_string())
                .and_then(|text| {
                    let change = HistoryRetentionChange::parse(&text)?;
                    if change.hourly_days.is_none() || change.daily_days.is_none() {
                        return Err("the file doesn't hold both hourlyDays and dailyDays".to_string());
                    }
                    Ok(change.apply_to(HistoryRetention::DEFAULT))
                }),
        };
        match result {
            Ok(kept) => {
                logging::info(format!(
                    "Keeping hourly history for {} days and daily totals for {} (0 is for good)",
                    kept.hourly_days, kept.daily_days
                ));
                kept
            }
            Err(problem) => {
                logging::warn(format!(
                    "Failed to load how long to keep history from {}; keeping it as long as possible: {problem}",
                    self.history_path.display()
                ));
                self.mark_unread(&self.history_path);
                self.record_last_error(
                    "history",
                    &format!(
                        "Failed to load how long to keep history, so it's kept as long as possible until it's set again: {problem}"
                    ),
                );
                HistoryRetention::LONGEST
            }
        }
    }

    /// Applies a change to what's set at that moment, keeps it for the next start and returns
    /// what was set before.
    pub fn update_history_retention(
        &self,
        get_current: impl FnOnce() -> HistoryRetention,
        change: HistoryRetentionChange,
        apply: impl FnOnce(HistoryRetention),
    ) -> Result<HistoryRetention, String> {
        let _save_guard = self.save_lock.lock();
        let before = get_current();
        let kept = change.apply_to(before);
        if let Some(problem) = kept.problem() {
            return Err(problem);
        }
        apply(kept);
        let temp = with_suffix(&self.history_path, ".tmp");
        let result = (|| -> io::Result<()> {
            if let Some(dir) = self.history_path.parent() {
                if !dir.as_os_str().is_empty() {
                    std::fs::create_dir_all(dir)?;
                }
            }
            let json = serde_json::to_string(&kept)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
            std::fs::write(&temp, json)?;
            std::fs::rename(&temp, &self.history_path)?;
            Ok(())
        })();
        match result {
            Ok(()) => {
                self.mark_read(&self.history_path);
                self.clear_last_error(Some("history"));
                self.control_plane.save_problems().saved("history");
                logging::info(format!(
                    "Now keeping hourly history for {} days and daily totals for {} (0 is for good)",
                    kept.hourly_days, kept.daily_days
                ));
            }
            Err(e) => {
                logging::error(format!(
                    "Failed to save how long to keep history to {}: {e}",
                    self.history_path.display()
                ));
                self.record_last_error(
                    "history",
                    &format!(
                        "How long history is kept is in effect but wasn't saved, so a restart will lose it: {e}"
                    ),
                );
                self.control_plane.save_problems().failed(
                    "history",
                    ServiceProblem::of(
                        service_problem_kinds::CHANGE,
                        Some(&self.history_path.display().to_string()),
                        &e.to_string(),
                    ),
                );
            }
        }
        Ok(before)
    }

    // ---- Quotas ----

    pub fn load_quotas(&self, quota_tracker: Option<&QuotaTracker>) -> bool {
        let Some(tracker) = quota_tracker else {
            return false;
        };
        if !self.quotas_path.exists() {
            return false;
        }
        let refusal = self.untrusted_refusal(&self.quotas_path);
        let result = match refusal {
            Some(message) => Err(message),
            None => self
                .read_all_text_with_sharing_retry(&self.quotas_path)
                .map_err(|e| e.to_string())
                .and_then(|text| {
                    serde_json::from_str::<QuotaFile>(&text)
                        .map_err(|e| format!("invalid JSON: {e}"))
                })
                .map(|file| {
                    file.quotas
                        .unwrap_or_default()
                        .into_iter()
                        .map(|entry| entry.map(QuotaEntry::into_saved))
                        .collect::<Vec<Option<SavedQuota>>>()
                }),
        };
        match result {
            Ok(saved) => {
                tracker.restore(&saved);
                true
            }
            Err(message) => {
                logging::error(format!(
                    "Failed to load quota use from {}; quotas count from now: {message}",
                    self.quotas_path.display()
                ));
                self.mark_unread(&self.quotas_path);
                self.record_last_error(
                    "quotas",
                    &format!(
                        "Failed to load what quotas had used before the restart, so they count from now: {message}"
                    ),
                );
                false
            }
        }
    }

    /// Saves what quotas have used. With `only_when_due`, writes at most once a minute unless
    /// the set of used-up quotas changed.
    pub fn save_quotas(&self, quota_tracker: Option<&QuotaTracker>, state_loaded: bool, only_when_due: bool) {
        let Some(tracker) = quota_tracker else {
            return;
        };
        if !state_loaded {
            return;
        }
        let mut state = self.quota_save_lock.lock();
        let quotas = tracker.save_states();
        let used_up = quotas
            .iter()
            .filter(|q| q.is_exceeded)
            .map(|q| q.rule_id.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let now = monotonic_ms();
        if only_when_due
            && state.last_saved_used_up.as_deref() == Some(used_up.as_str())
            && state
                .last_quota_save_ms
                .is_some_and(|last| now - last < QUOTA_SAVE_EVERY_MS)
        {
            return;
        }
        let file = QuotaFile {
            version: 1,
            quotas: Some(quotas.iter().cloned().map(|q| Some(QuotaEntry::from_saved(q))).collect()),
        };
        let json = match serde_json::to_string_pretty(&file) {
            Ok(json) => json,
            Err(e) => {
                logging::warn(format!("Failed to serialize quota use: {e}"));
                return;
            }
        };
        if state.last_quota_json.as_deref() != Some(json.as_str())
            && (!quotas.is_empty() || self.quotas_path.exists())
        {
            let temp = with_suffix(&self.quotas_path, ".tmp");
            let write_result = (|| -> io::Result<()> {
                if let Some(dir) = self.quotas_path.parent() {
                    if !dir.as_os_str().is_empty() {
                        std::fs::create_dir_all(dir)?;
                    }
                }
                std::fs::write(&temp, &json)?;
                std::fs::rename(&temp, &self.quotas_path)?;
                Ok(())
            })();
            match write_result {
                Ok(()) => {
                    state.last_quota_json = Some(json);
                    self.mark_read(&self.quotas_path);
                    self.control_plane.save_problems().saved("quotas");
                }
                Err(e) => {
                    logging::warn(format!(
                        "Failed to save quota use to {}: {e}",
                        self.quotas_path.display()
                    ));
                    self.control_plane.save_problems().failed(
                        "quotas",
                        ServiceProblem::of(
                            service_problem_kinds::QUOTA_USE,
                            Some(&self.quotas_path.display().to_string()),
                            &e.to_string(),
                        ),
                    );
                    return;
                }
            }
        }
        state.last_quota_save_ms = Some(now);
        state.last_saved_used_up = Some(used_up);
    }

    // ---- Stay paused marker ----

    pub fn stay_paused_marker_exists(&self) -> bool {
        if !self.stay_paused_path.exists() {
            return false;
        }
        if let Some(message) = self.untrusted_refusal(&self.stay_paused_path) {
            logging::warn(format!("Ignoring the stay-paused marker: {message}"));
            return false;
        }
        true
    }

    /// Writes or removes the stay-paused marker. Returns whether the marker exists afterwards.
    pub fn set_stay_paused_marker(&self, stay_paused: bool) -> bool {
        let result = (|| -> io::Result<()> {
            if stay_paused {
                self.ensure_data_directory();
                let stamp = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
                std::fs::write(&self.stay_paused_path, stamp)?;
            } else if self.stay_paused_path.exists() {
                let mut perms = std::fs::metadata(&self.stay_paused_path)?.permissions();
                perms.set_readonly(false);
                std::fs::set_permissions(&self.stay_paused_path, perms)?;
                std::fs::remove_file(&self.stay_paused_path)?;
            }
            Ok(())
        })();
        if let Err(e) = result {
            logging::warn(format!(
                "Could not change whether the engine stays paused at {}: {e}",
                self.stay_paused_path.display()
            ));
        }
        self.stay_paused_path.exists()
    }

    // ---- Last error ----

    pub fn record_last_error(&self, source: &str, message: &str) {
        let mut errors = self.last_error_lock.lock();
        let line = format!("{} [{source}] {message}", Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true));
        if let Some(slot) = errors.iter_mut().find(|(key, _)| key.eq_ignore_ascii_case(source)) {
            slot.1 = line;
        } else {
            errors.push((source.to_string(), line));
        }
        write_last_errors_locked(&errors, &self.last_error_path, &self.data_dir);
    }

    pub fn clear_last_error(&self, source: Option<&str>) {
        let mut errors = self.last_error_lock.lock();
        match source {
            None => errors.clear(),
            Some(source) => {
                let before = errors.len();
                errors.retain(|(key, _)| !key.eq_ignore_ascii_case(source));
                if errors.len() == before {
                    return;
                }
            }
        }
        write_last_errors_locked(&errors, &self.last_error_path, &self.data_dir);
    }

    /// Current recorded last errors as `(source, line)` pairs, for diagnostics and tests.
    pub fn last_errors(&self) -> Vec<(String, String)> {
        self.last_error_lock.lock().clone()
    }

    // ---- Internals ----

    fn read_all_text_with_sharing_retry(&self, path: &Path) -> io::Result<String> {
        run_with_sharing_retry_io(|| std::fs::read_to_string(path))
    }

    fn mark_load_failed(&self, kind: TrackedFileKind) {
        let _save_guard = self.save_lock.lock();
        let path = {
            let mut tracked = self.tracked.lock();
            let file = tracked.get_mut(kind);
            file.load_failed = true;
            file.path.clone()
        };
        let kept = keep_unreadable(&path);
        {
            let mut tracked = self.tracked.lock();
            tracked.get_mut(kind).copy_kept = kept;
        }
        if !kept {
            self.control_plane.refuse_changes(&format!(
                "{} didn't load and no copy of it could be kept, so saving a change would lose what's in it. Fix or move the file, then restart the OpenNetLimit-RS service.",
                path.display()
            ));
        }
    }
}

/// What the user set, not that a metered connection has it on just now.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AskModeFile {
    pub enabled: bool,
    pub ask_when_metered: bool,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct QuotaFile {
    version: i32,
    quotas: Option<Vec<Option<QuotaEntry>>>,
}

impl Default for QuotaFile {
    fn default() -> Self {
        Self {
            version: 1,
            quotas: None,
        }
    }
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct QuotaEntry {
    rule_id: Uuid,
    process_name: Option<String>,
    process_path: Option<String>,
    service_name: Option<String>,
    #[serde(serialize_with = "serialize_quota_period", deserialize_with = "deserialize_quota_period")]
    period: QuotaPeriod,
    period_start: NaiveDate,
    /// The rule's reset day when the period started (1.3.1); older files count as the 1st.
    #[serde(default = "default_quota_reset_day")]
    reset_day: i32,
    /// When the count began, in local time; older files start now.
    #[serde(default = "default_quota_counting_since")]
    counting_since: chrono::DateTime<chrono::Local>,
    used_bytes: i64,
    is_exceeded: bool,
    used_up_at_limit_bytes: i64,
    warning_notified: bool,
    exceeded_notified: bool,
}

fn default_quota_reset_day() -> i32 {
    1
}

fn default_quota_counting_since() -> chrono::DateTime<chrono::Local> {
    chrono::Local::now()
}

impl Default for QuotaEntry {
    fn default() -> Self {
        Self {
            rule_id: Uuid::nil(),
            process_name: None,
            process_path: None,
            service_name: None,
            period: QuotaPeriod::Daily,
            period_start: NaiveDate::default(),
            reset_day: 1,
            counting_since: chrono::Local::now(),
            used_bytes: 0,
            is_exceeded: false,
            used_up_at_limit_bytes: 0,
            warning_notified: false,
            exceeded_notified: false,
        }
    }
}

impl QuotaEntry {
    fn from_saved(saved: SavedQuota) -> Self {
        Self {
            rule_id: saved.rule_id,
            process_name: saved.process_name,
            process_path: saved.process_path,
            service_name: saved.service_name,
            period: saved.period,
            period_start: saved.period_start,
            reset_day: saved.reset_day,
            counting_since: saved.counting_since,
            used_bytes: saved.used_bytes,
            is_exceeded: saved.is_exceeded,
            used_up_at_limit_bytes: saved.used_up_at_limit_bytes,
            warning_notified: saved.warning_notified,
            exceeded_notified: saved.exceeded_notified,
        }
    }

    fn into_saved(self) -> SavedQuota {
        SavedQuota {
            rule_id: self.rule_id,
            process_name: self.process_name,
            process_path: self.process_path,
            service_name: self.service_name,
            period: self.period,
            period_start: self.period_start,
            reset_day: self.reset_day,
            counting_since: self.counting_since,
            used_bytes: self.used_bytes,
            is_exceeded: self.is_exceeded,
            used_up_at_limit_bytes: self.used_up_at_limit_bytes,
            warning_notified: self.warning_notified,
            exceeded_notified: self.exceeded_notified,
        }
    }
}

fn quota_period_to_str(period: QuotaPeriod) -> &'static str {
    match period {
        QuotaPeriod::Daily => "Daily",
        QuotaPeriod::Weekly => "Weekly",
        QuotaPeriod::Monthly => "Monthly",
    }
}

fn quota_period_from_str(text: &str) -> Option<QuotaPeriod> {
    if text.eq_ignore_ascii_case("Daily") {
        Some(QuotaPeriod::Daily)
    } else if text.eq_ignore_ascii_case("Weekly") {
        Some(QuotaPeriod::Weekly)
    } else if text.eq_ignore_ascii_case("Monthly") {
        Some(QuotaPeriod::Monthly)
    } else {
        None
    }
}

fn serialize_quota_period<S: serde::Serializer>(period: &QuotaPeriod, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(quota_period_to_str(*period))
}

fn deserialize_quota_period<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<QuotaPeriod, D::Error> {
    let value = serde_json::Value::deserialize(deserializer)?;
    match value {
        serde_json::Value::String(text) => quota_period_from_str(text.trim()).ok_or_else(|| {
            serde::de::Error::custom(format!("'{text}' is not a valid QuotaPeriod"))
        }),
        serde_json::Value::Number(number) => match number.as_i64() {
            Some(0) => Ok(QuotaPeriod::Daily),
            Some(1) => Ok(QuotaPeriod::Weekly),
            Some(2) => Ok(QuotaPeriod::Monthly),
            _ => Err(serde::de::Error::custom("invalid QuotaPeriod number")),
        },
        _ => Err(serde::de::Error::custom("expected a QuotaPeriod name")),
    }
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn is_sharing_violation_message(message: &str) -> bool {
    message.contains("os error 32") || message.contains("sharing violation")
}

fn run_with_sharing_retry_message<T, F>(mut load: F) -> Result<T, String>
where
    F: FnMut() -> Result<T, String>,
{
    let mut attempt = 0usize;
    loop {
        match load() {
            Ok(value) => return Ok(value),
            Err(message) => {
                if is_sharing_violation_message(&message) && attempt < SHARING_RETRY_DELAYS_MS.len() {
                    std::thread::sleep(Duration::from_millis(SHARING_RETRY_DELAYS_MS[attempt]));
                    attempt += 1;
                    continue;
                }
                return Err(message);
            }
        }
    }
}

fn run_with_sharing_retry_io<T, F>(mut load: F) -> io::Result<T>
where
    F: FnMut() -> io::Result<T>,
{
    let mut attempt = 0usize;
    loop {
        match load() {
            Ok(value) => return Ok(value),
            Err(e) => {
                let sharing = e.raw_os_error() == Some(SHARING_VIOLATION_OS_ERROR)
                    || e.to_string().contains("os error 32");
                if sharing && attempt < SHARING_RETRY_DELAYS_MS.len() {
                    std::thread::sleep(Duration::from_millis(SHARING_RETRY_DELAYS_MS[attempt]));
                    attempt += 1;
                    continue;
                }
                return Err(e);
            }
        }
    }
}

fn write_last_errors_locked(errors: &[(String, String)], last_error_path: &Path, data_dir: &Path) {
    let result = (|| -> io::Result<()> {
        if errors.is_empty() {
            if last_error_path.exists() {
                std::fs::remove_file(last_error_path)?;
            }
            return Ok(());
        }
        std::fs::create_dir_all(data_dir)?;
        let temp = with_suffix(last_error_path, ".tmp");
        let text = errors
            .iter()
            .map(|(_, line)| line.as_str())
            .collect::<Vec<_>>()
            .join("\r\n");
        std::fs::write(&temp, text)?;
        std::fs::rename(&temp, last_error_path)?;
        Ok(())
    })();
    // Best effort: never fail the service over error recording.
    let _ = result;
}

/// Whether `candidate` is a kept copy name for `name`: `name.unreadable`, `name.unreadable-2`,
/// `name.unreadable-3`, ...
pub fn is_kept_copy(candidate: &str, name: &str) -> bool {
    let prefix = format!("{name}.unreadable");
    if candidate.len() < prefix.len() || !candidate[..prefix.len()].eq_ignore_ascii_case(&prefix) {
        return false;
    }
    let rest = &candidate[prefix.len()..];
    if rest.is_empty() {
        return true;
    }
    let Some(digits) = rest.strip_prefix('-') else {
        return false;
    };
    if digits.len() < 1 || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    digits.parse::<u32>().map(|n| n >= 2).unwrap_or(false)
}

#[cfg(test)]
mod tests_131 {
    use super::*;
    use onl_engine::rules::RuleEngine;
    use std::sync::Arc;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("onl_sfs_{tag}_{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn untrusted_rules_file_is_refused_and_never_loaded() {
        let dir = temp_dir("untrusted");
        std::fs::write(
            dir.join("rules.json"),
            r#"{"version":1,"rules":[{"id":"11111111-1111-4111-8111-111111111111","processName":"planted"}]}"#,
        )
        .unwrap();
        let control = Arc::new(ControlPlaneState::new());
        let store = StateFileStore::new(&dir, control.clone());
        // Pretend another account owns or can change the file.
        *store.may_load.write() = Arc::new(|_| false);
        let engine = RuleEngine::new();
        assert!(!store.load_rules(&engine));
        assert!(engine.get_all_rules().is_empty(), "an untrusted file must not be loaded");
        assert!(store.unread_file().is_some());
        assert!(store
            .last_errors()
            .iter()
            .any(|(source, line)| source == "rules" && line.contains("Another account")));
        // Other loading paths refuse it too: the whole-PC limit and Ask mode stay as if missing.
        std::fs::write(dir.join("pc-limit.json"), r#"{"downloadBytesPerSecond":1000}"#).unwrap();
        assert_eq!(store.load_pc_limit(), WholePcLimit::OFF);
        std::fs::write(dir.join("history.json"), r#"{"hourlyDays":30,"dailyDays":0}"#).unwrap();
        assert_eq!(store.load_history_retention(), HistoryRetention::LONGEST);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn trusting_store_loads_files_it_wrote() {
        let dir = temp_dir("trusted");
        let control = Arc::new(ControlPlaneState::new());
        let store = StateFileStore::new(&dir, control.clone());
        let engine = RuleEngine::new();
        assert!(store.load_rules(&engine));
        std::fs::write(dir.join("history.json"), r#"{"hourlyDays":30,"dailyDays":0}"#).unwrap();
        let kept = store.load_history_retention();
        assert_eq!(kept, HistoryRetention { hourly_days: 30, daily_days: 0 });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_retention_loads_defaults_longest_and_updates_with_problems() {
        let dir = temp_dir("history");
        let control = Arc::new(ControlPlaneState::new());
        let store = StateFileStore::new(&dir, control.clone());
        assert_eq!(store.load_history_retention(), HistoryRetention::DEFAULT);

        std::fs::write(dir.join("history.json"), r#"{"hourlyDays":7,"dailyDays":90}"#).unwrap();
        assert_eq!(store.load_history_retention(), HistoryRetention::LONGEST);
        assert!(store
            .last_errors()
            .iter()
            .any(|(source, _)| source == "history"));

        let current = std::sync::Mutex::new(HistoryRetention::DEFAULT);
        let before = store
            .update_history_retention(
                || *current.lock().unwrap(),
                HistoryRetentionChange::parse(r#"{"dailyDays":0}"#).unwrap(),
                |kept| *current.lock().unwrap() = kept,
            )
            .unwrap();
        assert_eq!(before, HistoryRetention::DEFAULT);
        assert_eq!(*current.lock().unwrap(), HistoryRetention { hourly_days: 90, daily_days: 0 });
        let saved = std::fs::read_to_string(dir.join("history.json")).unwrap();
        assert!(saved.contains("\"dailyDays\":0"), "{saved}");
        assert!(control.save_problems().newest().is_none());

        let error = store
            .update_history_retention(
                || *current.lock().unwrap(),
                HistoryRetentionChange { hourly_days: Some(7), daily_days: None },
                |_| panic!("validated before applying"),
            )
            .unwrap_err();
        assert!(error.contains("30 to 365"), "{error}");

        // A save that can't write is in force and reported as a change problem.
        std::fs::remove_file(dir.join("history.json")).unwrap();
        std::fs::create_dir(dir.join("history.json")).unwrap();
        store
            .update_history_retention(
                || *current.lock().unwrap(),
                HistoryRetentionChange::parse(r#"{"hourlyDays":30}"#).unwrap(),
                |kept| *current.lock().unwrap() = kept,
            )
            .unwrap();
        assert_eq!(current.lock().unwrap().hourly_days, 30);
        let problem = control.save_problems().newest().unwrap();
        assert_eq!(problem.kind, service_problem_kinds::CHANGE);
        assert!(problem.file.unwrap().ends_with("history.json"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn saved_ask_mode_keeps_ask_when_metered() {
        let dir = temp_dir("askmetered");
        let control = Arc::new(ControlPlaneState::new());
        let store = StateFileStore::new(&dir, control.clone());
        let gate = AskGate::for_service(&Arc::new(onl_engine::interception::FlowTracker::new()), &dir);
        let status = store.save_ask_mode_file(
            &gate,
            AskModeFile { enabled: true, ask_when_metered: true },
        );
        assert!(status.enabled);
        let saved = std::fs::read_to_string(dir.join("ask-mode.json")).unwrap();
        assert!(saved.contains("\"enabled\": true"), "{saved}");
        assert!(saved.contains("\"askWhenMetered\": true"), "{saved}");
        let fresh = StateFileStore::new(&dir, Arc::new(ControlPlaneState::new()));
        assert!(fresh.load_ask_mode(Some(&gate)));
        assert!(fresh.saved_ask_mode().ask_when_metered);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_pause_profiles_and_metered_networks_persist_and_refuse_untrusted_files() {
        let dir = temp_dir("typed_settings");
        let control = Arc::new(ControlPlaneState::new());
        let store = StateFileStore::new(&dir, control.clone());
        assert_eq!(store.auto_pause_path(), dir.join("auto-pause.json"));
        assert_eq!(store.profiles_path(), dir.join("profiles.json"));
        assert_eq!(store.metered_networks_path(), dir.join("metered-networks.json"));

        let saved = store.save_auto_pause_config(
            AutoPauseConfig { enabled: true, processes: vec!["vgc.exe".into(), "VGC".into()] },
            |_| {},
        );
        assert_eq!(saved.processes, vec!["vgc"]);
        let saved = store.save_metered_networks(
            MeteredNetworks { names: vec![" My phone ".into(), "my phone".into()] },
            |_| {},
        );
        assert_eq!(saved.names, vec!["My phone"]);
        let mut state = ProfilesState::default();
        state.profiles.push("Gaming".into());
        state.active_profile = "Gaming".into();
        state.automatic = Some(false);
        state.triggers.insert(
            "Gaming".into(),
            ProfileTriggers { programs: vec!["steam.exe".into()], networks: vec!["Office".into()] },
        );
        state.pc_limits.insert(
            "Gaming".into(),
            WholePcLimit { download_bytes_per_second: 5000, upload_bytes_per_second: 0, include_lan: false, follow_line: false },
        );
        let saved = store.save_profiles(state, |_| {});
        assert_eq!(saved.active_profile, "Gaming");
        assert_eq!(saved.triggers_of("Gaming").programs, vec!["steam"]);
        assert!(control.save_problems().newest().is_none());

        let fresh = StateFileStore::new(&dir, Arc::new(ControlPlaneState::new()));
        assert_eq!(fresh.load_auto_pause_config().processes, vec!["vgc"]);
        assert_eq!(fresh.load_metered_networks().names, vec!["My phone"]);
        let loaded = fresh.load_profiles();
        assert_eq!(loaded.active_profile, "Gaming");
        assert_eq!(loaded.profiles, vec!["Default", "Gaming"]);
        assert_eq!(loaded.pc_limit_of("Gaming").unwrap().download_bytes_per_second, 5000);

        // Bad files fall back to defaults and record why.
        std::fs::write(dir.join("auto-pause.json"), "not json").unwrap();
        std::fs::write(dir.join("profiles.json"), "not json").unwrap();
        std::fs::write(dir.join("metered-networks.json"), "not json").unwrap();
        let broken = StateFileStore::new(&dir, Arc::new(ControlPlaneState::new()));
        assert!(broken.load_auto_pause_config().enabled);
        assert!(broken.load_auto_pause_config().processes.is_empty());
        assert_eq!(broken.load_profiles().active_profile, "Default");
        assert!(broken.load_metered_networks().names.is_empty());
        assert!(broken.unread_file().is_some());
        assert!(broken.last_errors().iter().any(|(source, _)| source == "profiles"));
        assert!(broken.last_errors().iter().any(|(source, _)| source == "auto-pause"));
        assert!(broken.last_errors().iter().any(|(source, _)| source == "metered-networks"));

        // Untrusted files written by another account are refused, not loaded.
        let untrusted_dir = temp_dir("typed_untrusted");
        std::fs::write(untrusted_dir.join("auto-pause.json"), r#"{"enabled":true,"processes":["vgc"]}"#).unwrap();
        std::fs::write(untrusted_dir.join("profiles.json"), r#"{"activeProfile":"Gaming","profiles":["Default","Gaming"]}"#).unwrap();
        std::fs::write(untrusted_dir.join("metered-networks.json"), r#"{"names":["My phone"]}"#).unwrap();
        let untrusted_control = Arc::new(ControlPlaneState::new());
        let untrusted = StateFileStore::new(&untrusted_dir, untrusted_control);
        *untrusted.may_load.write() = Arc::new(|_| false);
        assert!(untrusted.load_auto_pause_config().processes.is_empty());
        assert_eq!(untrusted.load_profiles().active_profile, "Default");
        assert!(untrusted.load_metered_networks().names.is_empty());
        assert!(untrusted.last_errors().iter().all(|(_, line)| line.contains("Another account")));
        assert!(untrusted.unread_file().is_some());

        // Saving over a file that couldn't be written still applies in memory and reports notSaved.
        std::fs::remove_file(dir.join("profiles.json")).unwrap();
        std::fs::create_dir(dir.join("profiles.json")).unwrap();
        let mut next = broken.load_profiles();
        next.profiles.push("Work".into());
        let applied = broken.save_profiles(next, |_| {});
        assert_eq!(applied.profiles, vec!["Default", "Work"]);
        let problem = broken.control_plane.save_problems().newest().unwrap();
        assert!(problem.file.unwrap().ends_with("profiles.json"));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&untrusted_dir);
    }
}

/// Keeps a copy of a file that couldn't be loaded, reusing an identical existing copy.
fn keep_unreadable(path: &Path) -> bool {
    let result = (|| -> io::Result<bool> {
        if !path.exists() {
            return Ok(true);
        }
        let content = std::fs::read(path)?;
        let directory = path.parent().unwrap_or_else(|| Path::new("."));
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        if let Ok(entries) = std::fs::read_dir(if directory.as_os_str().is_empty() { Path::new(".") } else { directory }) {
            for entry in entries.flatten() {
                let file_name = entry.file_name();
                let Some(file_name) = file_name.to_str() else { continue };
                if is_kept_copy(file_name, &name) {
                    if let Ok(meta) = entry.metadata() {
                        if meta.len() == content.len() as u64 {
                            if let Ok(existing) = std::fs::read(entry.path()) {
                                if existing == content {
                                    return Ok(true);
                                }
                            }
                        }
                    }
                }
            }
        }
        let mut copy = with_suffix(path, ".unreadable");
        let mut n = 2u32;
        while copy.exists() {
            copy = with_suffix(path, &format!(".unreadable-{n}"));
            n += 1;
        }
        std::fs::copy(path, &copy)?;
        logging::warn(format!("Kept a copy of {} as {}", path.display(), copy.display()));
        Ok(true)
    })();
    match result {
        Ok(kept) => kept,
        Err(e) => {
            logging::warn(format!("Could not keep a copy of {}: {e}", path.display()));
            false
        }
    }
}
