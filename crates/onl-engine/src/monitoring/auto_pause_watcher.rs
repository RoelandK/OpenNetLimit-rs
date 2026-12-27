//! Watches running processes against the user's anti-cheat auto-pause watchlist and decides when
//! the service should automatically pause WinDivert interception or resume after exit.

use super::running_processes;
use onl_core::models::AutoPauseConfig;
use parking_lot::{Mutex, RwLock};
use std::collections::HashSet;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoPauseDecision {
    None,
    Pause,
    UpdateTrigger,
    Resume,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoPauseEvaluation {
    pub decision: AutoPauseDecision,
    pub trigger_process: Option<String>,
}

impl AutoPauseEvaluation {
    pub fn new(decision: AutoPauseDecision, trigger_process: Option<String>) -> Self {
        Self {
            decision,
            trigger_process,
        }
    }
}

type ProcessEnumerator = Arc<dyn Fn() -> Vec<String> + Send + Sync>;

/// Watches running processes against the user's anti-cheat auto-pause watchlist and decides when
/// the service should automatically pause WinDivert interception or resume after exit.
pub struct AutoPauseWatcher {
    enumerate: RwLock<ProcessEnumerator>,
    config: Mutex<AutoPauseConfig>,
}

impl Default for AutoPauseWatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl AutoPauseWatcher {
    pub fn new() -> Self {
        Self::with_enumerator(Self::enumerate_running_process_names)
    }

    pub fn with_enumerator(enumerator: impl Fn() -> Vec<String> + Send + Sync + 'static) -> Self {
        Self {
            enumerate: RwLock::new(Arc::new(enumerator)),
            config: Mutex::new(AutoPauseConfig::default()),
        }
    }

    pub fn set_enumerator(&self, enumerator: impl Fn() -> Vec<String> + Send + Sync + 'static) {
        *self.enumerate.write() = Arc::new(enumerator);
    }

    pub fn get_config(&self) -> AutoPauseConfig {
        self.config.lock().clone()
    }

    pub fn set_config(&self, config: AutoPauseConfig) -> AutoPauseConfig {
        let normalized = config.normalized();
        *self.config.lock() = normalized.clone();
        normalized
    }

    /// Returns the first watchlisted process name currently running (in watchlist order), or None
    /// when auto-pause is disabled, the list is empty, or no listed process is running.
    pub fn find_active_trigger(&self) -> Option<String> {
        let watched = {
            let config = self.config.lock();
            if !config.enabled || config.processes.is_empty() {
                return None;
            }
            config.processes.clone()
        };
        let running = self.get_running_programs();
        watched
            .into_iter()
            .find(|candidate| {
                running
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(candidate))
            })
    }

    /// The names of the running programs, without .exe and matched whatever their case.
    pub fn get_running_programs(&self) -> HashSet<String> {
        let enumerate = self.enumerate.read().clone();
        enumerate()
            .into_iter()
            .filter_map(|name| AutoPauseConfig::normalize_single_name(&name))
            .collect()
    }

    /// Evaluates whether the packet engine should auto-pause, update its trigger label, or auto-resume.
    /// Manual pauses and Stay-paused are never overridden.
    pub fn evaluate(
        &self,
        is_paused: bool,
        is_auto_paused: bool,
        is_stay_paused: bool,
        current_trigger: Option<&str>,
    ) -> AutoPauseEvaluation {
        if let Some(trigger) = self.find_active_trigger() {
            if !is_paused {
                return AutoPauseEvaluation::new(AutoPauseDecision::Pause, Some(trigger));
            }
            if is_auto_paused
                && !current_trigger.is_some_and(|current| current.eq_ignore_ascii_case(&trigger))
            {
                return AutoPauseEvaluation::new(
                    AutoPauseDecision::UpdateTrigger,
                    Some(trigger),
                );
            }
            return AutoPauseEvaluation::new(AutoPauseDecision::None, None);
        }

        if is_auto_paused && is_paused && !is_stay_paused {
            return AutoPauseEvaluation::new(AutoPauseDecision::Resume, None);
        }

        AutoPauseEvaluation::new(AutoPauseDecision::None, None)
    }

    fn enumerate_running_process_names() -> Vec<String> {
        match running_processes::read() {
            Ok(processes) => processes
                .into_iter()
                .map(|process| process.name)
                .filter(|name| !name.trim().is_empty())
                .collect(),
            Err(_) => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn state_machine_pauses_updates_resumes_and_respects_manual_and_stay_paused() {
        let running = Arc::new(Mutex::new(HashSet::<String>::new()));
        let r = running.clone();
        let watcher = AutoPauseWatcher::with_enumerator(move || r.lock().iter().cloned().collect());
        watcher.set_config(AutoPauseConfig {
            enabled: true,
            processes: vec!["valorant".into(), "cod".into()],
        });
        assert_eq!(watcher.evaluate(false, false, false, None).decision, AutoPauseDecision::None);
        running.lock().insert("VALORANT".into());
        let eval = watcher.evaluate(false, false, false, None);
        assert_eq!(eval.decision, AutoPauseDecision::Pause);
        assert_eq!(eval.trigger_process.as_deref(), Some("valorant"));
        {
            let mut set = running.lock();
            set.remove("VALORANT");
            set.insert("COD".into());
        }
        let eval = watcher.evaluate(true, true, false, Some("valorant"));
        assert_eq!(eval.decision, AutoPauseDecision::UpdateTrigger);
        assert_eq!(eval.trigger_process.as_deref(), Some("cod"));
        assert_eq!(
            watcher.evaluate(true, false, false, None).decision,
            AutoPauseDecision::None
        );
        running.lock().clear();
        assert_eq!(
            watcher.evaluate(true, true, false, Some("cod")).decision,
            AutoPauseDecision::Resume
        );
        assert_eq!(
            watcher.evaluate(true, true, true, Some("cod")).decision,
            AutoPauseDecision::None
        );
        running.lock().insert("valorant".into());
        watcher.set_config(AutoPauseConfig { enabled: false, processes: vec!["valorant".into()] });
        assert_eq!(
            watcher.evaluate(true, true, false, Some("valorant")).decision,
            AutoPauseDecision::Resume
        );
    }

    #[test]
    fn disabled_watchlist_never_triggers() {
        let flag = Arc::new(AtomicBool::new(true));
        let f = flag.clone();
        let watcher = AutoPauseWatcher::with_enumerator(move || {
            if f.load(Ordering::SeqCst) {
                vec!["cod".into()]
            } else {
                vec![]
            }
        });
        assert!(watcher.evaluate(false, false, false, None).trigger_process.is_none());
        watcher.set_config(AutoPauseConfig { enabled: false, processes: vec!["cod".into()] });
        assert!(watcher.find_active_trigger().is_none());
    }
}
