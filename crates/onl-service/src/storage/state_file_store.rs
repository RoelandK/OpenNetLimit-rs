//! Persistent state files under the service data directory, mirroring
//! `Storage/StateFileStore.cs`: rules, alerts, whole-PC limit, Ask mode, quota usage, the
//! stay-paused marker, and the multi-source `last-error.txt`.

use crate::control::ControlPlaneState;
use chrono::{NaiveDate, Utc};
use onl_core::models::{AskStatus, QuotaPeriod, WholePcLimit};
use onl_engine::clock::monotonic_ms;
use onl_engine::rules::{
    AskGate, BandwidthAlertTracker, QuotaTracker, RuleEngine, SavedQuota,
};
use parking_lot::Mutex;
use serde::Deserialize;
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
    ask_mode_path: PathBuf,
    quotas_path: PathBuf,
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
            ask_mode_path: data_dir.join("ask-mode.json"),
            quotas_path: data_dir.join("quotas.json"),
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
            eprintln!("Could not create data directory {}: {e}", self.data_dir.display());
        }
    }

    // ---- Rules / alerts ----

    /// Loads `rules.json` into `rule_engine`. A read or parse failure records `last-error.txt`
    /// and marks the rules unreadable, keeping a copy before refusing any change.
    pub fn load_rules(&self, rule_engine: &RuleEngine) -> bool {
        let path = self.rules_path.clone();
        let result = run_with_sharing_retry_message(|| {
            rule_engine.load_rules(&path).map_err(|e| e.0)
        });
        match result {
            Ok(()) => true,
            Err(message) => {
                eprintln!("Failed to load rules from {}: {message}", path.display());
                self.record_last_error("rules", &format!("Failed to load rules: {message}"));
                self.mark_load_failed(TrackedFileKind::Rules);
                false
            }
        }
    }

    pub fn load_alerts(&self, alert_tracker: &BandwidthAlertTracker) -> bool {
        let path = self.alerts_path.clone();
        let result = run_with_sharing_retry_message(|| alert_tracker.load_rules(&path));
        match result {
            Ok(()) => true,
            Err(message) => {
                eprintln!("Failed to load alert rules from {}: {message}", path.display());
                self.record_last_error("alerts", &format!("Failed to load alert rules: {message}"));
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
                    eprintln!(
                        "The {what} weren't saved: {} didn't load and no copy of it could be kept",
                        file.path.display()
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
                self.clear_last_error(Some(error_key));
            }
            Err(e) => {
                eprintln!("Failed to save {what} to {}: {e}", path.display());
            }
        }
    }

    // ---- Whole-PC limit ----

    pub fn load_pc_limit(&self) -> WholePcLimit {
        if !self.pc_limit_path.exists() {
            return WholePcLimit::OFF;
        }
        let result = self
            .read_all_text_with_sharing_retry(&self.pc_limit_path)
            .map_err(|e| e.to_string())
            .and_then(|text| WholePcLimit::parse(&text));
        match result {
            Ok(limit) => limit,
            Err(problem) => {
                eprintln!(
                    "Failed to load the whole-PC limit from {}; starting without one: {problem}",
                    self.pc_limit_path.display()
                );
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
            Ok(()) => self.clear_last_error(Some("pc-limit")),
            Err(e) => {
                eprintln!(
                    "Failed to save the whole-PC limit to {}: {e}",
                    self.pc_limit_path.display()
                );
                self.record_last_error(
                    "pc-limit",
                    &format!(
                        "The whole-PC limit is in effect but wasn't saved, so a restart will lose it: {e}"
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
                "{} didn't load, so no rule names any app and Ask mode would hold every one. Fix the file and restart the OpenNetLimit service, or add a rule first.",
                self.rules_path.display()
            ))
        } else {
            None
        }
    }

    /// Reads `ask-mode.json` and turns Ask mode on when it was saved on and not refused.
    /// Returns whether Ask mode was turned on.
    pub fn load_ask_mode(&self, ask_gate: Option<&AskGate>) -> bool {
        let Some(gate) = ask_gate else {
            return false;
        };
        if !self.ask_mode_path.exists() {
            return false;
        }
        let parsed = self
            .read_all_text_with_sharing_retry(&self.ask_mode_path)
            .map_err(|e| e.to_string())
            .and_then(|text| {
                serde_json::from_str::<Option<AskModeFile>>(&text)
                    .map_err(|e| format!("invalid JSON: {e}"))
                    .map(|file| file)
            })
            .and_then(|file| file.ok_or_else(|| "the file holds no setting".to_string()));
        match parsed {
            Ok(file) => {
                if !file.enabled {
                    return false;
                }
                if let Some(refused) = self.ask_mode_refusal() {
                    eprintln!("Ask mode stays off this time: {refused}");
                    return false;
                }
                gate.set_enabled(true);
                true
            }
            Err(message) => {
                eprintln!(
                    "Failed to read Ask mode from {}; it's off: {message}",
                    self.ask_mode_path.display()
                );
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

    pub fn save_ask_mode(&self, gate: &AskGate, enabled: bool) -> AskStatus {
        let _save_guard = self.save_lock.lock();
        gate.set_enabled(enabled);
        let temp = with_suffix(&self.ask_mode_path, ".tmp");
        let result = (|| -> io::Result<()> {
            if let Some(dir) = self.ask_mode_path.parent() {
                if !dir.as_os_str().is_empty() {
                    std::fs::create_dir_all(dir)?;
                }
            }
            let json = serde_json::to_string_pretty(&AskModeFile { enabled })
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
            std::fs::write(&temp, json)?;
            std::fs::rename(&temp, &self.ask_mode_path)?;
            Ok(())
        })();
        match result {
            Ok(()) => self.clear_last_error(Some("ask-mode")),
            Err(e) => {
                eprintln!("Failed to save Ask mode to {}: {e}", self.ask_mode_path.display());
                self.record_last_error(
                    "ask-mode",
                    &format!(
                        "Ask mode is {} but that wasn't saved, so a restart will lose it: {e}",
                        if enabled { "on" } else { "off" }
                    ),
                );
            }
        }
        gate.status()
    }

    // ---- Quotas ----

    pub fn load_quotas(&self, quota_tracker: Option<&QuotaTracker>) -> bool {
        let Some(tracker) = quota_tracker else {
            return false;
        };
        if !self.quotas_path.exists() {
            return false;
        }
        let result = self
            .read_all_text_with_sharing_retry(&self.quotas_path)
            .map_err(|e| e.to_string())
            .and_then(|text| {
                serde_json::from_str::<QuotaFile>(&text).map_err(|e| format!("invalid JSON: {e}"))
            })
            .map(|file| {
                file.quotas
                    .unwrap_or_default()
                    .into_iter()
                    .map(|entry| entry.map(QuotaEntry::into_saved))
                    .collect::<Vec<Option<SavedQuota>>>()
            });
        match result {
            Ok(saved) => {
                tracker.restore(&saved);
                true
            }
            Err(message) => {
                eprintln!(
                    "Failed to load quota use from {}; quotas count from now: {message}",
                    self.quotas_path.display()
                );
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
                eprintln!("Failed to serialize quota use: {e}");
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
                Ok(()) => state.last_quota_json = Some(json),
                Err(e) => {
                    eprintln!(
                        "Failed to save quota use to {}: {e}",
                        self.quotas_path.display()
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
        self.stay_paused_path.exists()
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
            eprintln!(
                "Could not change whether the engine stays paused at {}: {e}",
                self.stay_paused_path.display()
            );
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
                "{} didn't load and no copy of it could be kept, so saving a change would lose what's in it. Fix or move the file, then restart the OpenNetLimit service.",
                path.display()
            ));
        }
    }
}

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct AskModeFile {
    enabled: bool,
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
    used_bytes: i64,
    is_exceeded: bool,
    used_up_at_limit_bytes: i64,
    warning_notified: bool,
    exceeded_notified: bool,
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
        eprintln!("Kept a copy of {} as {}", path.display(), copy.display());
        Ok(true)
    })();
    match result {
        Ok(kept) => kept,
        Err(e) => {
            eprintln!("Could not keep a copy of {}: {e}", path.display());
            false
        }
    }
}
