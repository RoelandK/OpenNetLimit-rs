//! Port of `ViewModels/TransferPowerWatch.cs`, `PowerWatchHandOver.cs` and
//! `PowerWatchDialog.xaml.cs`: a one-shot watch on one app's transfer rate that sleeps,
//! hibernates or shuts down the PC once the transfer has been active above a threshold and then
//! stays quiet below it for the chosen duration.

use crate::localization::{format as tr, text, Lang};
use crate::speed::{self, RateDisplayUnit};
use chrono::{DateTime, Utc};
use onl_core::models::ProcessTrafficInfo;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PowerWatchAction {
    Sleep,
    Hibernate,
    Shutdown,
}

impl PowerWatchAction {
    pub const ALL: [PowerWatchAction; 3] = [
        PowerWatchAction::Sleep,
        PowerWatchAction::Hibernate,
        PowerWatchAction::Shutdown,
    ];

    fn as_argument(self) -> &'static str {
        match self {
            PowerWatchAction::Sleep => "Sleep",
            PowerWatchAction::Hibernate => "Hibernate",
            PowerWatchAction::Shutdown => "Shutdown",
        }
    }

    fn parse_argument(text: &str) -> Option<Self> {
        match text {
            "Sleep" => Some(PowerWatchAction::Sleep),
            "Hibernate" => Some(PowerWatchAction::Hibernate),
            "Shutdown" => Some(PowerWatchAction::Shutdown),
            _ => None,
        }
    }

    pub fn label_key(self) -> &'static str {
        match self {
            PowerWatchAction::Sleep => "PowerWatch_ActionSleep",
            PowerWatchAction::Hibernate => "PowerWatch_ActionHibernate",
            PowerWatchAction::Shutdown => "PowerWatch_ActionShutdown",
        }
    }

    pub fn display_name(self, lang: Lang) -> String {
        text(lang, self.label_key())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum PowerWatchPhase {
    #[default]
    Inactive,
    WaitingForTraffic,
    Armed,
    CountingDown,
    Executed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferPowerWatchConfig {
    pub process_name: String,
    pub action: PowerWatchAction,
    pub threshold_bytes_per_second: i64,
    pub quiet_duration: Duration,
}

impl TransferPowerWatchConfig {
    pub const DEFAULT_THRESHOLD_KBPS: i64 = 64;
    pub const DEFAULT_THRESHOLD_KILOBITS: i64 = 512;
    pub const MAX_THRESHOLD_KBPS: i64 = 1_048_576;
    pub const MAX_THRESHOLD_KILOBITS: i64 =
        (Self::MAX_THRESHOLD_KBPS * 1024) / 125;
    pub const DEFAULT_QUIET_MINUTES: i64 = 3;
    pub const MAX_QUIET_MINUTES: i64 = 240;

    /// Checks the threshold (in the unit box's whole units) and the quiet minutes.
    pub fn validate(
        threshold_units: i64,
        quiet_minutes: i64,
        rate_unit: RateDisplayUnit,
    ) -> Result<(), &'static str> {
        let max_threshold = if rate_unit.is_bits() {
            Self::MAX_THRESHOLD_KILOBITS
        } else {
            Self::MAX_THRESHOLD_KBPS
        };
        if threshold_units < 1 || threshold_units > max_threshold {
            return Err(if rate_unit.is_bits() {
                "PowerWatch_BadThresholdBits"
            } else {
                "PowerWatch_BadThreshold"
            });
        }
        if quiet_minutes < 1 || quiet_minutes > Self::MAX_QUIET_MINUTES {
            return Err("PowerWatch_BadMinutes");
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PowerWatchTickResult {
    pub should_restore_from_tray: bool,
    pub should_execute_action: bool,
    pub action: PowerWatchAction,
}

impl Default for PowerWatchAction {
    fn default() -> Self {
        PowerWatchAction::Sleep
    }
}

pub const FINAL_WARNING_WINDOW: Duration = Duration::from_secs(60);
/// How long the main window's once-a-second checks may stop before the watch counts as having
/// missed something.
pub const MAX_CHECK_GAP: Duration = Duration::from_secs(30);

pub struct TransferPowerWatch {
    clock: Box<dyn Fn() -> DateTime<Utc>>,
    max_gap: Option<Duration>,
    last_tick: Option<DateTime<Utc>>,
    quiet_since: Option<DateTime<Utc>>,
    restored_for_final_warning: bool,
    config: Option<TransferPowerWatchConfig>,
    phase: PowerWatchPhase,
    remaining: Duration,
}

impl Default for TransferPowerWatch {
    fn default() -> Self {
        Self::new()
    }
}

impl TransferPowerWatch {
    pub fn new() -> Self {
        Self::with_clock(Box::new(Utc::now), None)
    }

    /// The watch the window uses: a gap between checks longer than 30 seconds (the PC slept, or
    /// the watch was being edited) is left out of the quiet time.
    pub fn for_main_window() -> Self {
        Self::with_clock(Box::new(Utc::now), Some(MAX_CHECK_GAP))
    }

    pub fn with_clock(clock: Box<dyn Fn() -> DateTime<Utc>>, max_gap: Option<Duration>) -> Self {
        Self {
            clock,
            max_gap,
            last_tick: None,
            quiet_since: None,
            restored_for_final_warning: false,
            config: None,
            phase: PowerWatchPhase::Inactive,
            remaining: Duration::ZERO,
        }
    }

    pub fn config(&self) -> Option<&TransferPowerWatchConfig> {
        self.config.as_ref()
    }

    pub fn phase(&self) -> PowerWatchPhase {
        self.phase
    }

    pub fn remaining(&self) -> Duration {
        self.remaining
    }

    pub fn is_active(&self) -> bool {
        self.config.is_some()
            && matches!(
                self.phase,
                PowerWatchPhase::WaitingForTraffic | PowerWatchPhase::Armed | PowerWatchPhase::CountingDown
            )
    }

    pub fn is_final_warning(&self) -> bool {
        self.phase == PowerWatchPhase::CountingDown && self.remaining <= FINAL_WARNING_WINDOW
    }

    /// Takes a watch over from the copy of the app this one replaced, armed if it was there.
    pub fn take_over(&mut self, config: TransferPowerWatchConfig, armed: bool) {
        self.start(config);
        if armed {
            self.phase = PowerWatchPhase::Armed;
        }
    }

    pub fn start(&mut self, config: TransferPowerWatchConfig) {
        let process_name = config.process_name.trim().to_string();
        if process_name.is_empty() {
            return;
        }
        self.config = Some(TransferPowerWatchConfig {
            process_name,
            ..config
        });
        self.phase = PowerWatchPhase::WaitingForTraffic;
        self.quiet_since = None;
        self.restored_for_final_warning = false;
        self.remaining = config.quiet_duration;
    }

    /// Updates watch parameters from the Edit dialog. Preserves the armed state when watching the
    /// same process, resetting any active quiet countdown so the new duration applies in full.
    pub fn update(&mut self, config: TransferPowerWatchConfig) {
        let keep_armed = self.config.as_ref().is_some_and(|current| {
            current.process_name.eq_ignore_ascii_case(config.process_name.trim())
                && matches!(
                    self.phase,
                    PowerWatchPhase::Armed | PowerWatchPhase::CountingDown
                )
        });
        self.start(config);
        if keep_armed {
            self.phase = PowerWatchPhase::Armed;
        }
    }

    pub fn cancel(&mut self) {
        self.config = None;
        self.phase = PowerWatchPhase::Inactive;
        self.quiet_since = None;
        self.restored_for_final_warning = false;
        self.remaining = Duration::ZERO;
    }

    /// Suspends any active quiet countdown while the service can't see the traffic (it
    /// disconnected, or the engine is paused or stopped), since a transfer still running would
    /// look quiet.
    pub fn on_service_disconnected(&mut self) {
        if self.phase == PowerWatchPhase::CountingDown {
            self.phase = PowerWatchPhase::Armed;
            self.quiet_since = None;
            self.restored_for_final_warning = false;
            self.remaining = self
                .config
                .as_ref()
                .map(|config| config.quiet_duration)
                .unwrap_or(Duration::ZERO);
        }
    }

    /// Advances the watch using the latest snapshot of active processes. Processes matching the
    /// watched name are summed so multi-process downloaders stay armed while any worker is active.
    pub fn tick(&mut self, processes: &[ProcessTrafficInfo]) -> PowerWatchTickResult {
        let Some(cfg) = self.config.as_ref() else {
            return PowerWatchTickResult::default();
        };
        if !self.is_active() {
            return PowerWatchTickResult::default();
        }
        let mut combined_rate: i64 = 0;
        for proc in processes {
            if proc.process_name.eq_ignore_ascii_case(&cfg.process_name) {
                combined_rate += proc.current_download_bytes_per_second.max(0)
                    + proc.current_upload_bytes_per_second.max(0);
            }
        }
        self.tick_rate(combined_rate)
    }

    pub fn tick_rate(&mut self, combined_bytes_per_second: i64) -> PowerWatchTickResult {
        let Some(cfg) = self.config.clone() else {
            return PowerWatchTickResult::default();
        };
        if !self.is_active() {
            return PowerWatchTickResult::default();
        }
        let now = (self.clock)();
        let gap = self
            .last_tick
            .map(|last| (now - last).to_std().unwrap_or(Duration::ZERO))
            .unwrap_or(Duration::ZERO);
        self.last_tick = Some(now);

        if combined_bytes_per_second >= cfg.threshold_bytes_per_second {
            self.phase = PowerWatchPhase::Armed;
            self.quiet_since = None;
            self.restored_for_final_warning = false;
            self.remaining = cfg.quiet_duration;
            return PowerWatchTickResult::default();
        }

        // Never start counting down until active traffic has been observed at least once.
        if self.phase == PowerWatchPhase::WaitingForTraffic {
            return PowerWatchTickResult::default();
        }

        if self.phase == PowerWatchPhase::Armed {
            self.phase = PowerWatchPhase::CountingDown;
            self.quiet_since = Some(now);
            self.remaining = cfg.quiet_duration;
            return self.check_final_warning(&cfg);
        }

        // Phase == CountingDown
        if self.max_gap.is_some_and(|max| gap > max) {
            let mut left = self.remaining.max(FINAL_WARNING_WINDOW);
            if left > cfg.quiet_duration {
                left = cfg.quiet_duration;
            }
            let quiet = chrono::Duration::from_std(cfg.quiet_duration).unwrap_or_default();
            let left_chrono = chrono::Duration::from_std(left).unwrap_or_default();
            self.quiet_since = Some(now - (quiet - left_chrono));
            self.restored_for_final_warning = false;
        }
        let elapsed = self
            .quiet_since
            .map(|since| (now - since).to_std().unwrap_or(Duration::ZERO))
            .unwrap_or(Duration::ZERO);
        self.remaining = cfg.quiet_duration.saturating_sub(elapsed);
        if self.remaining.is_zero() {
            let action = cfg.action;
            self.phase = PowerWatchPhase::Executed;
            self.quiet_since = None;
            self.restored_for_final_warning = false;
            return PowerWatchTickResult {
                should_restore_from_tray: false,
                should_execute_action: true,
                action,
            };
        }
        self.check_final_warning(&cfg)
    }

    fn check_final_warning(&mut self, cfg: &TransferPowerWatchConfig) -> PowerWatchTickResult {
        if !self.restored_for_final_warning && self.remaining <= FINAL_WARNING_WINDOW {
            self.restored_for_final_warning = true;
            return PowerWatchTickResult {
                should_restore_from_tray: true,
                should_execute_action: false,
                action: cfg.action,
            };
        }
        PowerWatchTickResult::default()
    }

    pub fn banner_text(&self, lang: Lang) -> String {
        let Some(cfg) = self.config.as_ref() else {
            return String::new();
        };
        if !self.is_active() {
            return String::new();
        }
        let action_name = cfg.action.display_name(lang);
        let threshold = speed::format_rate(cfg.threshold_bytes_per_second, RateDisplayUnit::BytesPerSecond);
        let quiet_minutes = ((cfg.quiet_duration.as_secs_f64() / 60.0).round() as i64).max(1);
        match self.phase {
            PowerWatchPhase::WaitingForTraffic => tr(
                lang,
                "PowerWatch_BannerWaiting",
                &[&cfg.process_name, &threshold, &action_name],
            ),
            PowerWatchPhase::Armed => tr(
                lang,
                "PowerWatch_BannerArmed",
                &[
                    &cfg.process_name,
                    &action_name,
                    &quiet_minutes.to_string(),
                    &threshold,
                ],
            ),
            PowerWatchPhase::CountingDown => tr(
                lang,
                "PowerWatch_BannerCountdown",
                &[
                    &cfg.process_name,
                    &action_name,
                    &format_countdown(self.remaining),
                ],
            ),
            _ => String::new(),
        }
    }

    /// What a copy of the app started as administrator needs to carry the watch on, or None.
    pub fn hand_over(&self) -> Option<PowerWatchHandOver> {
        let config = self.config.clone()?;
        self.is_active().then(|| PowerWatchHandOver {
            config,
            armed: self.phase != PowerWatchPhase::WaitingForTraffic,
        })
    }
}

pub fn format_countdown(remaining: Duration) -> String {
    let total_seconds = remaining.as_secs_f64().ceil().max(0.0) as u64;
    let minutes = total_seconds / 60;
    let seconds = total_seconds % 60;
    format!("{minutes}:{seconds:02}")
}

// ---------------------------------------------------------------------------------------------
// Hand-over through the command line (`PowerWatchHandOver.cs`)
// ---------------------------------------------------------------------------------------------

/// A running power watch on its way to the copy of the app that "Restart as administrator"
/// starts, as command-line arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowerWatchHandOver {
    pub config: TransferPowerWatchConfig,
    /// The transfer was already seen running, so quiet counts from the start.
    pub armed: bool,
}

impl PowerWatchHandOver {
    pub const OPTION: &'static str = "--power-watch";

    /// The option and its value. The program's name comes last, since it can hold anything.
    pub fn to_arguments(&self) -> Vec<String> {
        vec![
            Self::OPTION.to_string(),
            format!(
                "{}|{}|{}|{}|{}",
                self.config.action.as_argument(),
                self.config.threshold_bytes_per_second,
                self.config.quiet_duration.as_secs(),
                if self.armed { "armed" } else { "waiting" },
                self.config.process_name
            ),
        ]
    }

    /// The watch in the arguments, or None when there's none or it doesn't read as one.
    pub fn from_arguments(args: &[String]) -> Option<Self> {
        let mut index = 0;
        while index + 1 < args.len() {
            if !args[index].eq_ignore_ascii_case(Self::OPTION) {
                index += 1;
                continue;
            }
            let value = &args[index + 1];
            let parts: Vec<&str> = value.splitn(5, '|').collect();
            if parts.len() != 5 {
                return None;
            }
            let action = PowerWatchAction::parse_argument(parts[0])?;
            let threshold: i64 = parse_unsigned(parts[1])?;
            let seconds: u64 = parse_unsigned(parts[2])?;
            if threshold <= 0
                || !(60..=(TransferPowerWatchConfig::MAX_QUIET_MINUTES as u64 * 60)).contains(&seconds)
                || parts[4].trim().is_empty()
            {
                return None;
            }
            return Some(Self {
                config: TransferPowerWatchConfig {
                    process_name: parts[4].to_string(),
                    action,
                    threshold_bytes_per_second: threshold,
                    quiet_duration: Duration::from_secs(seconds),
                },
                armed: parts[3] == "armed",
            });
        }
        None
    }
}

fn parse_unsigned<T: std::str::FromStr>(text: &str) -> Option<T> {
    if text.is_empty() || !text.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

// ---------------------------------------------------------------------------------------------
// Dialog (`PowerWatchDialog.xaml.cs`)
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowerWatchDialogError {
    pub key: &'static str,
    pub focus_minutes: bool,
}

#[derive(Clone, Debug)]
pub struct PowerWatchDialogState {
    pub process_name: String,
    pub existing: Option<TransferPowerWatchConfig>,
    pub action: PowerWatchAction,
    pub threshold: String,
    pub quiet_minutes: String,
    pub rate_unit: RateDisplayUnit,
    pub error: Option<&'static str>,
}

impl PowerWatchDialogState {
    pub fn new(process_name: &str, existing: Option<TransferPowerWatchConfig>, rate_unit: RateDisplayUnit) -> Self {
        let process_name = process_name.trim().to_string();
        let unit_bytes = rate_unit.input_unit_bytes();
        let initial_units = match &existing {
            Some(config) => speed::units(config.threshold_bytes_per_second, unit_bytes).max(1),
            None => {
                if rate_unit.is_bits() {
                    TransferPowerWatchConfig::DEFAULT_THRESHOLD_KILOBITS
                } else {
                    TransferPowerWatchConfig::DEFAULT_THRESHOLD_KBPS
                }
            }
        };
        let initial_minutes = match &existing {
            Some(config) => ((config.quiet_duration.as_secs_f64() / 60.0).round() as i64).max(1),
            None => TransferPowerWatchConfig::DEFAULT_QUIET_MINUTES,
        };
        Self {
            process_name,
            action: existing.as_ref().map(|config| config.action).unwrap_or(PowerWatchAction::Sleep),
            existing,
            threshold: initial_units.to_string(),
            quiet_minutes: initial_minutes.to_string(),
            rate_unit,
            error: None,
        }
    }

    pub fn start_label_key(&self) -> &'static str {
        if self.existing.is_some() {
            "Action_Save"
        } else {
            "PowerWatch_StartButton"
        }
    }

    pub fn build_config(&self) -> Result<TransferPowerWatchConfig, PowerWatchDialogError> {
        let existing_threshold = self
            .existing
            .as_ref()
            .map(|config| config.threshold_bytes_per_second)
            .unwrap_or(0);
        let threshold_bytes = match speed::try_bytes(&self.threshold, self.rate_unit, existing_threshold) {
            Some(bytes) => bytes,
            None => {
                return Err(PowerWatchDialogError {
                    key: if self.rate_unit.is_bits() {
                        "PowerWatch_BadThresholdBits"
                    } else {
                        "PowerWatch_BadThreshold"
                    },
                    focus_minutes: false,
                })
            }
        };
        let minutes_text = self.quiet_minutes.trim();
        let minutes: i64 = match parse_unsigned::<u32>(minutes_text) {
            Some(minutes) => minutes as i64,
            None => {
                return Err(PowerWatchDialogError {
                    key: "PowerWatch_BadMinutes",
                    focus_minutes: true,
                })
            }
        };
        let unit_bytes = self.rate_unit.input_unit_bytes();
        // Text that still reads as the watch's current threshold keeps the exact byte rate; it is
        // already known to be valid, so pass a placeholder whole unit for the bounds check.
        let units = if existing_threshold > 0 && threshold_bytes == existing_threshold {
            1
        } else {
            speed::units(threshold_bytes, unit_bytes)
        };
        if let Err(key) = TransferPowerWatchConfig::validate(units, minutes, self.rate_unit) {
            return Err(PowerWatchDialogError {
                key,
                focus_minutes: key == "PowerWatch_BadMinutes",
            });
        }
        Ok(TransferPowerWatchConfig {
            process_name: self.process_name.trim().to_string(),
            action: self.action,
            threshold_bytes_per_second: threshold_bytes,
            quiet_duration: Duration::from_secs(minutes as u64 * 60),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// System power action
// ---------------------------------------------------------------------------------------------

/// Executes the requested Windows power action. Only called when a watch finishes (or by hand
/// from the banner), never by unit tests.
#[cfg(windows)]
pub fn execute_power_action(lang: Lang, action: PowerWatchAction) -> Result<(), String> {
    match action {
        PowerWatchAction::Sleep => {
            if !unsafe { SetSuspendState(false, false, false) } {
                return Err(text(lang, "PowerWatch_SleepFailed"));
            }
            Ok(())
        }
        PowerWatchAction::Hibernate => {
            if !unsafe { SetSuspendState(true, false, false) } {
                return Err(text(lang, "PowerWatch_HibernateFailed"));
            }
            Ok(())
        }
        PowerWatchAction::Shutdown => {
            let system_dir = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
            let shutdown = std::path::PathBuf::from(system_dir).join("System32").join("shutdown.exe");
            let mut child = std::process::Command::new(&shutdown)
                .args(["/s", "/t", "0"])
                .spawn()
                .map_err(|_| text(lang, "PowerWatch_ShutdownStartFailed"))?;
            let started = std::time::Instant::now();
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        if status.success() {
                            return Ok(());
                        }
                        let code = status.code().unwrap_or(-1);
                        return Err(tr(lang, "PowerWatch_ShutdownExitFailed", &[&code.to_string()]));
                    }
                    Ok(None) if started.elapsed() >= Duration::from_secs(5) => return Ok(()),
                    Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                    Err(_) => return Err(text(lang, "PowerWatch_ShutdownStartFailed")),
                }
            }
        }
    }
}

#[cfg(windows)]
#[link(name = "powrprof")]
extern "system" {
    fn SetSuspendState(hibernate: bool, force_critical: bool, disable_wake_event: bool) -> bool;
}

#[cfg(not(windows))]
pub fn execute_power_action(lang: Lang, _action: PowerWatchAction) -> Result<(), String> {
    Err(text(lang, "PowerWatch_SleepFailed"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    fn clock_at(now: Rc<RefCell<DateTime<Utc>>>) -> Box<dyn Fn() -> DateTime<Utc>> {
        Box::new(move || *now.borrow())
    }

    fn cfg(action: PowerWatchAction, threshold: i64, minutes: u64) -> TransferPowerWatchConfig {
        TransferPowerWatchConfig {
            process_name: "steam".into(),
            action,
            threshold_bytes_per_second: threshold,
            quiet_duration: Duration::from_secs(minutes * 60),
        }
    }

    #[test]
    fn validation_bounds_threshold_and_minutes_in_both_units() {
        assert!(TransferPowerWatchConfig::validate(1, 1, RateDisplayUnit::BytesPerSecond).is_ok());
        assert!(TransferPowerWatchConfig::validate(1_048_576, 240, RateDisplayUnit::BytesPerSecond).is_ok());
        assert_eq!(
            TransferPowerWatchConfig::validate(0, 3, RateDisplayUnit::BytesPerSecond),
            Err("PowerWatch_BadThreshold")
        );
        assert_eq!(
            TransferPowerWatchConfig::validate(1_048_577, 3, RateDisplayUnit::BytesPerSecond),
            Err("PowerWatch_BadThreshold")
        );
        assert!(TransferPowerWatchConfig::validate(1, 3, RateDisplayUnit::BitsPerSecond).is_ok());
        assert_eq!(
            TransferPowerWatchConfig::validate(0, 3, RateDisplayUnit::BitsPerSecond),
            Err("PowerWatch_BadThresholdBits")
        );
        assert_eq!(
            TransferPowerWatchConfig::validate(1, 0, RateDisplayUnit::BytesPerSecond),
            Err("PowerWatch_BadMinutes")
        );
        assert_eq!(
            TransferPowerWatchConfig::validate(1, 241, RateDisplayUnit::BytesPerSecond),
            Err("PowerWatch_BadMinutes")
        );
    }

    #[test]
    fn watch_waits_for_traffic_then_counts_down_and_restores_at_final_warning() {
        let now = Rc::new(RefCell::new(DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap()));
        let mut watch = TransferPowerWatch::with_clock(clock_at(now.clone()), None);
        watch.start(cfg(PowerWatchAction::Sleep, 1000, 3));
        assert_eq!(watch.phase(), PowerWatchPhase::WaitingForTraffic);
        assert!(watch.is_active());

        // Below the threshold before any traffic: stays waiting.
        let result = watch.tick_rate(0);
        assert_eq!(result, PowerWatchTickResult::default());
        assert_eq!(watch.phase(), PowerWatchPhase::WaitingForTraffic);

        // Above the threshold arms the watch.
        watch.tick_rate(5000);
        assert_eq!(watch.phase(), PowerWatchPhase::Armed);
        assert_eq!(watch.remaining(), Duration::from_secs(180));

        // Dropping below starts the countdown; still > 60s left so no final warning yet.
        let result = watch.tick_rate(0);
        assert!(!result.should_restore_from_tray && !result.should_execute_action);
        assert_eq!(watch.phase(), PowerWatchPhase::CountingDown);
        assert_eq!(watch.remaining(), Duration::from_secs(180));

        // After 121 seconds quiet, 59 seconds remain: final warning brings the window back once.
        *now.borrow_mut() += chrono::Duration::seconds(121);
        let result = watch.tick_rate(0);
        assert!(result.should_restore_from_tray);
        assert!(!result.should_execute_action);
        assert_eq!(result.action, PowerWatchAction::Sleep);
        assert!(watch.is_final_warning());
        assert_eq!(watch.remaining(), Duration::from_secs(59));
        let again = watch.tick_rate(0);
        assert!(!again.should_restore_from_tray);

        // Traffic picking up again resets the countdown.
        watch.tick_rate(2000);
        assert_eq!(watch.phase(), PowerWatchPhase::Armed);

        // Another quiet stretch finishes the watch and asks for Sleep.
        watch.tick_rate(0);
        *now.borrow_mut() += chrono::Duration::seconds(180);
        let done = watch.tick_rate(0);
        assert!(done.should_execute_action);
        assert_eq!(done.action, PowerWatchAction::Sleep);
        assert_eq!(watch.phase(), PowerWatchPhase::Executed);
        assert!(!watch.is_active());
    }

    #[test]
    fn processes_are_summed_and_paused_service_suspends_countdown() {
        let now = Rc::new(RefCell::new(DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap()));
        let mut watch = TransferPowerWatch::with_clock(clock_at(now.clone()), None);
        watch.start(TransferPowerWatchConfig {
            process_name: "Downloader".into(),
            action: PowerWatchAction::Shutdown,
            threshold_bytes_per_second: 1000,
            quiet_duration: Duration::from_secs(120),
        });
        let process = |name: &str, down: i64, up: i64| ProcessTrafficInfo {
            process_name: name.into(),
            current_download_bytes_per_second: down,
            current_upload_bytes_per_second: up,
            ..ProcessTrafficInfo::default()
        };
        let list = vec![process("downloader", 600, 400), process("other", 9000, 9000)];
        watch.tick(&list);
        assert_eq!(watch.phase(), PowerWatchPhase::Armed, "matching workers are summed");

        watch.tick(&[process("other", 9000, 0)]);
        assert_eq!(watch.phase(), PowerWatchPhase::CountingDown);
        *now.borrow_mut() += chrono::Duration::seconds(100);
        watch.tick_rate(0);
        assert_eq!(watch.remaining(), Duration::from_secs(20));
        watch.on_service_disconnected();
        assert_eq!(watch.phase(), PowerWatchPhase::Armed);
        assert_eq!(watch.remaining(), Duration::from_secs(120));
    }

    #[test]
    fn long_gap_leaves_time_out_and_restarts_final_warning_in_full() {
        let now = Rc::new(RefCell::new(DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap()));
        let mut watch = TransferPowerWatch::with_clock(clock_at(now.clone()), Some(MAX_CHECK_GAP));
        watch.start(cfg(PowerWatchAction::Hibernate, 100, 5));
        watch.tick_rate(1000);
        watch.tick_rate(0);
        assert_eq!(watch.remaining(), Duration::from_secs(300));
        // Tick every second until 30 seconds remain, then a long gap (the PC slept) leaves that
        // time out and runs the final warning in full again.
        for _ in 0..270 {
            *now.borrow_mut() += chrono::Duration::seconds(1);
            watch.tick_rate(0);
        }
        assert_eq!(watch.remaining(), Duration::from_secs(30));
        *now.borrow_mut() += chrono::Duration::seconds(90);
        let result = watch.tick_rate(0);
        assert_eq!(watch.remaining(), Duration::from_secs(60));
        assert!(watch.is_final_warning());
        assert!(result.should_restore_from_tray);
    }

    #[test]
    fn update_keeps_armed_for_same_process_only() {
        let watch_clock = Rc::new(RefCell::new(DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap()));
        let mut watch = TransferPowerWatch::with_clock(clock_at(watch_clock), None);
        watch.start(cfg(PowerWatchAction::Sleep, 1000, 3));
        watch.tick_rate(5000);
        watch.update(cfg(PowerWatchAction::Shutdown, 2000, 10));
        assert_eq!(watch.phase(), PowerWatchPhase::Armed);
        assert_eq!(watch.config().unwrap().action, PowerWatchAction::Shutdown);
        assert_eq!(watch.remaining(), Duration::from_secs(600));
        let mut other = cfg(PowerWatchAction::Sleep, 1000, 3);
        other.process_name = "firefox".into();
        watch.update(other);
        assert_eq!(watch.phase(), PowerWatchPhase::WaitingForTraffic);
        watch.cancel();
        assert!(!watch.is_active());
        assert!(watch.config().is_none());
    }

    #[test]
    fn banner_text_and_countdown() {
        let now = Rc::new(RefCell::new(DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap()));
        let mut watch = TransferPowerWatch::with_clock(clock_at(now.clone()), None);
        watch.start(cfg(PowerWatchAction::Sleep, 64 * 1024, 3));
        assert_eq!(
            watch.banner_text(Lang::En),
            "Sleep when steam finishes. Waiting for it to go above 64.0 KB/s first."
        );
        watch.tick_rate(100_000);
        assert_eq!(
            watch.banner_text(Lang::En),
            "Sleep when steam finishes, once it stays below 64.0 KB/s for 3 min."
        );
        watch.tick_rate(0);
        *now.borrow_mut() += chrono::Duration::seconds(30);
        watch.tick_rate(0);
        assert_eq!(watch.banner_text(Lang::En), "steam looks finished. Sleep in 2:30.");
        assert_eq!(format_countdown(Duration::from_millis(61_000)), "1:01");
        assert_eq!(format_countdown(Duration::ZERO), "0:00");
        assert_eq!(
            PowerWatchAction::Hibernate.display_name(Lang::En),
            "Hibernate"
        );
        assert_ne!(PowerWatchAction::Shutdown.display_name(Lang::Es), "Shut down");
    }

    #[test]
    fn hand_over_round_trips_arguments_and_rejects_junk() {
        let handover = PowerWatchHandOver {
            config: TransferPowerWatchConfig {
                process_name: "My | App".into(),
                action: PowerWatchAction::Shutdown,
                threshold_bytes_per_second: 65536,
                quiet_duration: Duration::from_secs(180),
            },
            armed: true,
        };
        let args = handover.to_arguments();
        assert_eq!(args[0], "--power-watch");
        assert_eq!(args[1], "Shutdown|65536|180|armed|My | App");
        assert_eq!(PowerWatchHandOver::from_arguments(&args), Some(handover.clone()));

        let mut other = vec!["onl-ui.exe".to_string()];
        other.extend(args);
        assert_eq!(PowerWatchHandOver::from_arguments(&other), Some(handover));
        assert!(PowerWatchHandOver::from_arguments(&["onl-ui.exe".into()]).is_none());
        assert!(PowerWatchHandOver::from_arguments(&["--power-watch".into()]).is_none());
        for bad in [
            "--power-watch|Sleep|0|180|waiting|steam",
            "--power-watch|Sleep|100|59|waiting|steam",
            "--power-watch|Sleep|100|14400|waiting|steam",
            "--power-watch|Explode|100|180|waiting|steam",
            "--power-watch|Sleep|100|180|waiting|   ",
            "--power-watch|Sleep|100|180|waiting",
            "--power-watch|Sleep|-1|180|waiting|steam",
        ] {
            assert!(
                PowerWatchHandOver::from_arguments(&[bad.to_string()]).is_none(),
                "{bad}"
            );
        }
        // armed flag is exactly "armed"; anything else counts as waiting.
        let waiting = PowerWatchHandOver::from_arguments(&[
            "--power-watch".into(),
            "Sleep|100|180|waiting|steam".into(),
        ])
        .unwrap();
        assert!(!waiting.armed);
    }

    #[test]
    fn dialog_defaults_validate_and_build_config() {
        let mut dialog = PowerWatchDialogState::new("  steam ", None, RateDisplayUnit::BytesPerSecond);
        assert_eq!(dialog.action, PowerWatchAction::Sleep);
        assert_eq!(dialog.threshold, "64");
        assert_eq!(dialog.quiet_minutes, "3");
        assert_eq!(dialog.start_label_key(), "PowerWatch_StartButton");
        assert_eq!(
            dialog.build_config().unwrap(),
            TransferPowerWatchConfig {
                process_name: "steam".into(),
                action: PowerWatchAction::Sleep,
                threshold_bytes_per_second: 64 * 1024,
                quiet_duration: Duration::from_secs(180),
            }
        );
        dialog.quiet_minutes = "0".into();
        let err = dialog.build_config().unwrap_err();
        assert_eq!(err.key, "PowerWatch_BadMinutes");
        assert!(err.focus_minutes);
        dialog.quiet_minutes = "5".into();
        dialog.threshold = "nonsense".into();
        assert_eq!(dialog.build_config().unwrap_err().key, "PowerWatch_BadThreshold");
        dialog.threshold = "2 Mbps".into();
        assert_eq!(dialog.build_config().unwrap().threshold_bytes_per_second, 250_000);
        dialog.threshold = "0".into();
        assert_eq!(dialog.build_config().unwrap_err().key, "PowerWatch_BadThreshold");

        let bits = PowerWatchDialogState::new("steam", None, RateDisplayUnit::BitsPerSecond);
        assert_eq!(bits.threshold, "512");
        assert_eq!(bits.build_config().unwrap().threshold_bytes_per_second, 64_000);

        let existing = TransferPowerWatchConfig {
            process_name: "steam".into(),
            action: PowerWatchAction::Hibernate,
            threshold_bytes_per_second: 500 * 1024,
            quiet_duration: Duration::from_secs(10 * 60),
        };
        let mut edit = PowerWatchDialogState::new("steam", Some(existing.clone()), RateDisplayUnit::BytesPerSecond);
        assert_eq!(edit.action, PowerWatchAction::Hibernate);
        assert_eq!(edit.threshold, "500");
        assert_eq!(edit.quiet_minutes, "10");
        assert_eq!(edit.start_label_key(), "Action_Save");
        assert_eq!(edit.build_config().unwrap(), existing);
        // Text that reads back as the same value keeps the exact byte rate.
        edit.threshold = "nonsense".into();
        edit.threshold = "500".into();
        assert_eq!(edit.build_config().unwrap(), existing);
    }
}
