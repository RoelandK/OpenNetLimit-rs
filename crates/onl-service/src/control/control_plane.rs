//! Mirror of `Control/ControlPlaneState.cs`: callbacks and shared state the engine host fills
//! in and the IPC/REST front ends (through the backend) read.

use crate::api::ApiKeySettings;
use crate::backend::BackendError;
use crate::control::SaveProblems;
use crate::storage::TrafficStatsDb;
use onl_core::ipc::DiagnosticInfo;
use onl_core::models::{AskAnswer, AskStatus, OpenConnection, WholePcLimit, WholePcLimitChange};
use onl_engine::monitoring::ConnectionLogEntry;
use onl_engine::rules::{QuotaState, QuotaTracker};
use parking_lot::RwLock;
use std::sync::Arc;

pub type DiagnosticProvider = Arc<dyn Fn() -> DiagnosticInfo + Send + Sync>;
pub type ConnectionLogProvider = Arc<dyn Fn() -> Vec<ConnectionLogEntry> + Send + Sync>;
pub type PauseHandler = Arc<dyn Fn(bool) -> Result<DiagnosticInfo, BackendError> + Send + Sync>;
pub type ResumeHandler = Arc<dyn Fn() -> Result<DiagnosticInfo, BackendError> + Send + Sync>;
pub type PcLimitProvider = Arc<dyn Fn() -> WholePcLimit + Send + Sync>;
pub type PcLimitHandler = Arc<dyn Fn(WholePcLimit) -> Result<WholePcLimit, BackendError> + Send + Sync>;
pub type PcLimitChangeHandler =
    Arc<dyn Fn(WholePcLimitChange) -> Result<WholePcLimit, BackendError> + Send + Sync>;
pub type OpenConnectionsProvider = Arc<dyn Fn(Option<u32>) -> Vec<OpenConnection> + Send + Sync>;
pub type AskStatusProvider = Arc<dyn Fn() -> AskStatus + Send + Sync>;
pub type AskModeHandler = Arc<dyn Fn(bool) -> Result<AskStatus, BackendError> + Send + Sync>;
pub type AskAnswerHandler = Arc<dyn Fn(AskAnswer) -> Result<AskStatus, BackendError> + Send + Sync>;

/// Shared state matching the C# `ControlPlaneState`. Every callback slot can be installed
/// after construction, so the engine host can build the state before its components exist.
#[derive(Default)]
pub struct ControlPlaneState {
    diagnostic_provider: RwLock<Option<DiagnosticProvider>>,
    connection_log_provider: RwLock<Option<ConnectionLogProvider>>,
    stats_provider: RwLock<Option<Arc<TrafficStatsDb>>>,
    quota_tracker: RwLock<Option<Arc<QuotaTracker>>>,
    changes_refused: RwLock<Option<String>>,
    pause_handler: RwLock<Option<PauseHandler>>,
    resume_handler: RwLock<Option<ResumeHandler>>,
    pc_limit_provider: RwLock<Option<PcLimitProvider>>,
    pc_limit_handler: RwLock<Option<PcLimitHandler>>,
    pc_limit_change_handler: RwLock<Option<PcLimitChangeHandler>>,
    open_connections_provider: RwLock<Option<OpenConnectionsProvider>>,
    ask_status_provider: RwLock<Option<AskStatusProvider>>,
    ask_mode_handler: RwLock<Option<AskModeHandler>>,
    ask_answer_handler: RwLock<Option<AskAnswerHandler>>,
    api_keys: RwLock<Option<Arc<ApiKeySettings>>>,
    save_problems: SaveProblems,
}

impl ControlPlaneState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Why changes to rules, alerts and the whole-PC limit are refused, or `None`.
    pub fn changes_refused(&self) -> Option<String> {
        self.changes_refused.read().clone()
    }

    pub fn set_changes_refused(&self, reason: Option<String>) {
        *self.changes_refused.write() = reason;
    }

    /// Adds a refusal reason, keeping any earlier one, as `StateFileStore.RefuseChanges` does.
    pub fn refuse_changes(&self, reason: &str) {
        let mut slot = self.changes_refused.write();
        *slot = Some(match slot.take() {
            Some(earlier) => format!("{earlier} {reason}"),
            None => reason.to_string(),
        });
    }

    pub fn set_diagnostic_provider(&self, provider: DiagnosticProvider) {
        *self.diagnostic_provider.write() = Some(provider);
    }

    pub fn set_connection_log_provider(&self, provider: ConnectionLogProvider) {
        *self.connection_log_provider.write() = Some(provider);
    }

    pub fn set_stats_provider(&self, stats: Arc<TrafficStatsDb>) {
        *self.stats_provider.write() = Some(stats);
    }

    pub fn stats_provider(&self) -> Option<Arc<TrafficStatsDb>> {
        self.stats_provider.read().clone()
    }

    pub fn set_quota_tracker(&self, tracker: Arc<QuotaTracker>) {
        *self.quota_tracker.write() = Some(tracker);
    }

    pub fn set_pause_handler(&self, handler: PauseHandler) {
        *self.pause_handler.write() = Some(handler);
    }

    pub fn set_resume_handler(&self, handler: ResumeHandler) {
        *self.resume_handler.write() = Some(handler);
    }

    pub fn set_pc_limit_provider(&self, provider: PcLimitProvider) {
        *self.pc_limit_provider.write() = Some(provider);
    }

    pub fn set_pc_limit_handler(&self, handler: PcLimitHandler) {
        *self.pc_limit_handler.write() = Some(handler);
    }

    pub fn set_pc_limit_change_handler(&self, handler: PcLimitChangeHandler) {
        *self.pc_limit_change_handler.write() = Some(handler);
    }

    pub fn set_open_connections_provider(&self, provider: OpenConnectionsProvider) {
        *self.open_connections_provider.write() = Some(provider);
    }

    pub fn set_ask_status_provider(&self, provider: AskStatusProvider) {
        *self.ask_status_provider.write() = Some(provider);
    }

    pub fn set_ask_mode_handler(&self, handler: AskModeHandler) {
        *self.ask_mode_handler.write() = Some(handler);
    }

    pub fn set_ask_answer_handler(&self, handler: AskAnswerHandler) {
        *self.ask_answer_handler.write() = Some(handler);
    }

    pub fn set_api_keys(&self, settings: Arc<ApiKeySettings>) {
        *self.api_keys.write() = Some(settings);
    }

    pub fn api_keys(&self) -> Option<Arc<ApiKeySettings>> {
        self.api_keys.read().clone()
    }

    /// What couldn't be saved, for the replies to changes and for the status.
    pub fn save_problems(&self) -> &SaveProblems {
        &self.save_problems
    }

    // ---- Convenience accessors mirroring the C# class ----

    pub fn get_diagnostics(&self) -> DiagnosticInfo {
        let mut info = match self.diagnostic_provider.read().as_ref() {
            Some(provider) => provider(),
            None => DiagnosticInfo::new(),
        };
        if info.problem.is_none() {
            info.problem = self.save_problems.newest();
        }
        info
    }

    pub fn get_connection_log(&self) -> Vec<ConnectionLogEntry> {
        match self.connection_log_provider.read().as_ref() {
            Some(provider) => provider(),
            None => Vec::new(),
        }
    }

    pub fn get_quota_states(&self) -> Vec<QuotaState> {
        match self.quota_tracker.read().as_ref() {
            Some(tracker) => tracker.get_all_quota_states(),
            None => Vec::new(),
        }
    }

    pub fn get_pc_limit(&self) -> WholePcLimit {
        match self.pc_limit_provider.read().as_ref() {
            Some(provider) => provider(),
            None => WholePcLimit::OFF,
        }
    }

    pub fn get_open_connections(&self, process_id: Option<u32>) -> Vec<OpenConnection> {
        match self.open_connections_provider.read().as_ref() {
            Some(provider) => provider(process_id),
            None => Vec::new(),
        }
    }

    pub fn get_ask_status(&self) -> AskStatus {
        match self.ask_status_provider.read().as_ref() {
            Some(provider) => provider(),
            None => AskStatus::default(),
        }
    }

    pub fn pause(&self, stay_paused: bool) -> Result<DiagnosticInfo, BackendError> {
        let handler = self.pause_handler.read().clone();
        match handler {
            Some(handler) => handler(stay_paused),
            None => Err(BackendError::unavailable("engine control unavailable")),
        }
    }

    pub fn resume(&self) -> Result<DiagnosticInfo, BackendError> {
        let handler = self.resume_handler.read().clone();
        match handler {
            Some(handler) => handler(),
            None => Err(BackendError::unavailable("engine control unavailable")),
        }
    }

    pub fn set_pc_limit(&self, limit: WholePcLimit) -> Result<WholePcLimit, BackendError> {
        if let Some(problem) = limit.problem() {
            return Err(BackendError::invalid(problem));
        }
        let handler = self.pc_limit_handler.read().clone();
        match handler {
            Some(handler) => handler(limit),
            None => Err(BackendError::unavailable("engine control unavailable")),
        }
    }

    pub fn change_pc_limit(&self, change: WholePcLimitChange) -> Result<WholePcLimit, BackendError> {
        let handler = self.pc_limit_change_handler.read().clone();
        match handler {
            Some(handler) => handler(change),
            None => Err(BackendError::unavailable("engine control unavailable")),
        }
    }

    pub fn set_ask_mode(&self, enabled: bool) -> Result<AskStatus, BackendError> {
        let handler = self.ask_mode_handler.read().clone();
        match handler {
            Some(handler) => handler(enabled),
            None => Err(BackendError::unavailable("engine control unavailable")),
        }
    }

    pub fn answer_ask(&self, answer: AskAnswer) -> Result<AskStatus, BackendError> {
        let handler = self.ask_answer_handler.read().clone();
        match handler {
            Some(handler) => handler(answer),
            None => Err(BackendError::unavailable("engine control unavailable")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_safe_and_empty() {
        let state = ControlPlaneState::new();
        assert!(!state.get_diagnostics().running);
        assert!(state.get_connection_log().is_empty());
        assert!(state.get_quota_states().is_empty());
        assert_eq!(state.get_pc_limit(), WholePcLimit::OFF);
        assert!(state.get_open_connections(Some(5)).is_empty());
        assert!(!state.get_ask_status().enabled);
        assert_eq!(state.pause(false).unwrap_err().message, "engine control unavailable");
        assert_eq!(state.resume().unwrap_err().message, "engine control unavailable");
        assert_eq!(state.set_pc_limit(WholePcLimit::OFF).unwrap_err().message, "engine control unavailable");
        assert_eq!(state.set_ask_mode(true).unwrap_err().message, "engine control unavailable");
    }

    #[test]
    fn refusal_reasons_accumulate() {
        let state = ControlPlaneState::new();
        state.refuse_changes("first");
        state.refuse_changes("second");
        assert_eq!(state.changes_refused().as_deref(), Some("first second"));
        state.set_changes_refused(None);
        assert!(state.changes_refused().is_none());
    }

    #[test]
    fn providers_are_used() {
        let state = ControlPlaneState::new();
        state.set_diagnostic_provider(Arc::new(|| {
            let mut info = DiagnosticInfo::new();
            info.running = true;
            info
        }));
        assert!(state.get_diagnostics().running);
        state.set_pc_limit_provider(Arc::new(|| WholePcLimit {
            download_bytes_per_second: 10,
            upload_bytes_per_second: 20,
            include_lan: true,
            follow_line: false,
        }));
        assert_eq!(state.get_pc_limit().download_bytes_per_second, 10);
    }
}
