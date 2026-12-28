//! Pure pause/stay-paused state logic separated from `EngineLifecycleController.cs`.
//!
//! The I/O-bound half of the original controller (starting/stopping the WinDivert interceptor,
//! unloading the driver, signature checks and the engine gate) belongs to the next wave's
//! `EngineLifecycleController`; it drives this state machine and supplies the driver reasons.

use onl_core::ipc::DiagnosticInfo;

/// The pause-related diagnostics and transitions of `EngineLifecycleController`.
#[derive(Debug, Clone)]
pub struct EnginePauseState {
    pub paused: bool,
    pub stay_paused: bool,
    pub engine_error: Option<String>,
    pub driver_loaded_reason: Option<String>,
    pub resume_refusal: Option<String>,
    pub engine_started: bool,
    pub stopping: bool,
    pub changing_driver: bool,
}

impl Default for EnginePauseState {
    fn default() -> Self {
        Self::new()
    }
}

impl EnginePauseState {
    pub const UNLOADING_REASON: &'static str = "The WinDivert driver is unloading.";
    pub const LOADING_REASON: &'static str = "OpenNetLimit-RS is loading the WinDivert driver to resume.";
    pub const STOPPED_AFTER_ERRORS: &'static str =
        "The packet engine stopped after repeated errors. Restart the OpenNetLimit-RS service.";

    pub fn new() -> Self {
        Self {
            paused: false,
            stay_paused: false,
            engine_error: None,
            driver_loaded_reason: None,
            resume_refusal: None,
            engine_started: false,
            stopping: false,
            changing_driver: false,
        }
    }

    pub fn set_prerequisite_failure(&mut self, error: impl Into<String>) {
        self.engine_error = Some(error.into());
    }

    /// `EngineLifecycleController.StartAtBootAsync`'s state transition. Returns whether the
    /// driver should be unloaded because the stay-paused marker was present.
    pub fn start_at_boot(&mut self, stay_paused_marker_exists: bool) -> bool {
        if stay_paused_marker_exists {
            self.mark_driver_changing(Self::UNLOADING_REASON, false);
            self.paused = true;
            self.stay_paused = true;
            return true;
        }
        false
    }

    pub fn mark_engine_started(&mut self) {
        self.engine_started = true;
        self.engine_error = None;
    }

    pub fn mark_driver_changing(&mut self, placeholder: &str, nothing_holds_it: bool) {
        if nothing_holds_it
            || matches!(
                self.driver_loaded_reason.as_deref(),
                None | Some(Self::UNLOADING_REASON) | Some(Self::LOADING_REASON)
            )
        {
            self.driver_loaded_reason = Some(placeholder.to_string());
        }
        self.changing_driver = true;
    }

    pub fn set_driver_reason(&mut self, reason: Option<String>) {
        self.driver_loaded_reason = reason;
    }

    /// Begins a pause: marks the driver as changing, clears the engine error and sets paused.
    pub fn begin_pause(&mut self) {
        self.mark_driver_changing(Self::UNLOADING_REASON, false);
        self.paused = true;
        self.engine_error = None;
    }

    /// Finishes a pause after the stay-paused marker was written or removed and the driver
    /// unload attempt returned its reason.
    pub fn finish_pause(&mut self, stay_paused_marker_present: bool, driver_reason: Option<String>) {
        self.stay_paused = stay_paused_marker_present;
        self.set_driver_reason(driver_reason);
        self.changing_driver = false;
    }

    /// Whether a resume may proceed; refuses while the driver is still unloading. Mirrors the
    /// refusal branch of `ResumeAsync` and records the refusal in the state.
    pub fn can_resume(&mut self, driver_stop_pending: bool, why_loaded: Option<&str>) -> bool {
        if self.paused && driver_stop_pending {
            let held = why_loaded.unwrap_or(Self::UNLOADING_REASON);
            let refusal = format!("It can't resume until the driver finishes unloading. {held}");
            self.resume_refusal = Some(refusal.clone());
            self.engine_error = Some(refusal);
            self.driver_loaded_reason = Some(held.to_string());
            return false;
        }
        true
    }

    /// Begins a resume once `can_resume` allowed it. Returns whether the driver was already
    /// unloaded before the attempt (used for choosing the fallback path).
    pub fn begin_resume(&mut self, driver_unloaded: bool) -> bool {
        let was_paused = self.paused;
        if was_paused {
            self.engine_error = None;
        } else if self.engine_error.is_none() && self.engine_started {
            self.engine_error = Some(Self::STOPPED_AFTER_ERRORS.to_string());
        }
        self.resume_refusal = None;
        let driver_was_unloaded = was_paused && driver_unloaded;
        self.mark_driver_changing(Self::LOADING_REASON, driver_was_unloaded);
        driver_was_unloaded
    }

    /// Finishes a resume attempt. `started` tells whether the interceptor came up.
    pub fn finish_resume(
        &mut self,
        started: bool,
        stay_paused_marker_present_after_clear: bool,
        driver_was_unloaded: bool,
        driver_reason: Option<String>,
    ) {
        if started {
            self.engine_error = None;
            self.paused = false;
            self.driver_loaded_reason = None;
            self.stay_paused = stay_paused_marker_present_after_clear;
            self.engine_started = true;
        } else if driver_was_unloaded {
            self.stay_paused = stay_paused_marker_present_after_clear;
            self.set_driver_reason(driver_reason);
        } else {
            self.set_driver_reason(driver_reason);
        }
        self.changing_driver = false;
    }

    /// Whether a stay-paused marker should be retried to be cleared on a status read: the
    /// engine is not paused, is running, isn't stopping, yet `stay_paused` is still set.
    pub fn should_retry_clearing_stay_paused(&self, running: bool) -> bool {
        self.stay_paused && !self.paused && running && !self.stopping
    }

    /// Projects the pause state onto a `DiagnosticInfo`, mirroring `GetDiagnosticInfo`'s
    /// pure parts. `running` is the interceptor's current running flag.
    pub fn apply_to_diagnostics(&self, diag: &mut DiagnosticInfo, running: bool) {
        let mut paused = self.paused;
        if !paused && !running && self.paused {
            paused = true;
        }
        let mut engine_error = self.engine_error.clone();
        if engine_error.is_none()
            && self.engine_started
            && !running
            && !self.stopping
            && !paused
            && !self.changing_driver
        {
            engine_error = Some(Self::STOPPED_AFTER_ERRORS.to_string());
        }
        diag.running = running;
        diag.paused = paused;
        diag.stay_paused = self.stay_paused;
        diag.engine_error = engine_error;
        diag.driver_loaded_reason = if paused {
            if self.changing_driver {
                self.driver_loaded_reason.clone()
            } else {
                self.driver_loaded_reason.clone()
            }
        } else {
            None
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pause_sets_stay_marker_and_reason() {
        let mut state = EnginePauseState::new();
        state.mark_engine_started();
        state.begin_pause();
        assert!(state.paused);
        assert!(state.changing_driver);
        assert_eq!(state.driver_loaded_reason.as_deref(), Some(EnginePauseState::UNLOADING_REASON));
        state.finish_pause(true, Some("held by app.exe".to_string()));
        assert!(state.stay_paused);
        assert!(!state.changing_driver);
        assert_eq!(state.driver_loaded_reason.as_deref(), Some("held by app.exe"));

        let mut diag = DiagnosticInfo::new();
        state.apply_to_diagnostics(&mut diag, false);
        assert!(diag.paused);
        assert!(diag.stay_paused);
        assert!(!diag.running);
        assert_eq!(diag.driver_loaded_reason.as_deref(), Some("held by app.exe"));
    }

    #[test]
    fn resume_refused_while_driver_still_unloading() {
        let mut state = EnginePauseState::new();
        state.begin_pause();
        state.finish_pause(false, None);
        assert!(!state.can_resume(true, Some("app.exe still holds it")));
        assert_eq!(
            state.engine_error.as_deref(),
            Some("It can't resume until the driver finishes unloading. app.exe still holds it")
        );
        assert!(state.can_resume(false, None));
    }

    #[test]
    fn resume_clears_pause_and_stay_marker() {
        let mut state = EnginePauseState::new();
        state.mark_engine_started();
        state.begin_pause();
        state.finish_pause(true, None);
        assert!(state.can_resume(false, None));
        let driver_was_unloaded = state.begin_resume(true);
        assert!(driver_was_unloaded);
        assert!(state.changing_driver);
        state.finish_resume(true, false, driver_was_unloaded, None);
        assert!(!state.paused);
        assert!(!state.stay_paused);
        assert!(!state.changing_driver);
        assert_eq!(state.driver_loaded_reason, None);
    }

    #[test]
    fn failed_resume_keeps_paused_state() {
        let mut state = EnginePauseState::new();
        state.begin_pause();
        state.finish_pause(true, Some("old".to_string()));
        state.begin_resume(false);
        state.finish_resume(false, true, false, Some("new".to_string()));
        assert!(state.paused);
        assert_eq!(state.driver_loaded_reason.as_deref(), Some("new"));
        assert!(state.stay_paused);
    }

    #[test]
    fn boot_with_marker_is_paused_and_asks_to_unload() {
        let mut state = EnginePauseState::new();
        assert!(state.start_at_boot(true));
        assert!(state.paused);
        assert!(state.stay_paused);
        assert!(state.changing_driver);
        assert!(!EnginePauseState::new().start_at_boot(false));
    }

    #[test]
    fn stopped_engine_gets_error_once_settled() {
        let mut state = EnginePauseState::new();
        state.mark_engine_started();
        let mut diag = DiagnosticInfo::new();
        state.apply_to_diagnostics(&mut diag, false);
        assert_eq!(diag.engine_error.as_deref(), Some(EnginePauseState::STOPPED_AFTER_ERRORS));
        state.stopping = true;
        state.apply_to_diagnostics(&mut diag, false);
        assert!(diag.engine_error.is_none());
    }
}
