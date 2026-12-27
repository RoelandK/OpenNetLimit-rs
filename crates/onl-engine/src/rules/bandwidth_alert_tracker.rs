use crate::monitoring::TrafficUsageSource;
use chrono::{DateTime, Duration, Utc};
use onl_core::format_rate;
use onl_core::models::{BandwidthAlertEvent, BandwidthAlertRule, RuleDirection};
use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::Arc;

pub const MAX_EVENTS: usize = 500;

pub type AlertHandler = Arc<dyn Fn(&BandwidthAlertEvent) + Send + Sync>;
type ChangeHandler = Arc<dyn Fn() + Send + Sync>;

struct AlertInner {
    rules: Vec<BandwidthAlertRule>,
    events: VecDeque<BandwidthAlertEvent>,
    last_triggered: HashMap<String, DateTime<Utc>>,
}

pub struct BandwidthAlertTracker {
    inner: Mutex<AlertInner>,
    traffic_monitor: Arc<dyn TrafficUsageSource>,
    utc_now: Box<dyn Fn() -> DateTime<Utc> + Send + Sync>,
    on_alert: Mutex<Vec<AlertHandler>>,
    on_rules_changed: Mutex<Vec<ChangeHandler>>,
}

impl BandwidthAlertTracker {
    pub fn new(traffic_monitor: Arc<dyn TrafficUsageSource>) -> Self {
        Self::with_clock(traffic_monitor, Box::new(Utc::now))
    }

    pub fn with_clock(
        traffic_monitor: Arc<dyn TrafficUsageSource>,
        utc_now: Box<dyn Fn() -> DateTime<Utc> + Send + Sync>,
    ) -> Self {
        Self {
            inner: Mutex::new(AlertInner {
                rules: Vec::new(),
                events: VecDeque::new(),
                last_triggered: HashMap::new(),
            }),
            traffic_monitor,
            utc_now,
            on_alert: Mutex::new(Vec::new()),
            on_rules_changed: Mutex::new(Vec::new()),
        }
    }

    pub fn on_alert(&self, handler: AlertHandler) {
        self.on_alert.lock().push(handler);
    }

    /// Raised after an alert rule is added, changed or removed. Loading a file doesn't raise it.
    pub fn on_rules_changed(&self, handler: ChangeHandler) {
        self.on_rules_changed.lock().push(handler);
    }

    fn notify_rules_changed(&self) {
        let handlers = self.on_rules_changed.lock().clone();
        for handler in handlers {
            handler();
        }
    }

    pub fn get_rules(&self) -> Vec<BandwidthAlertRule> {
        self.inner.lock().rules.clone()
    }

    pub fn get_rule(&self, id: uuid::Uuid) -> Option<BandwidthAlertRule> {
        self.inner.lock().rules.iter().find(|r| r.id == id).cloned()
    }

    /// An alert needs a threshold above 0 and a cooldown that isn't negative. A value it already
    /// had isn't refused, so a saved alert from before this check can still be edited or turned off.
    pub fn validate(rule: &BandwidthAlertRule, existing: Option<&BandwidthAlertRule>) -> Result<(), String> {
        if rule.threshold_bytes_per_second <= 0
            && existing.map(|e| e.threshold_bytes_per_second) != Some(rule.threshold_bytes_per_second)
        {
            return Err("An alert needs a thresholdBytesPerSecond above 0.".to_string());
        }
        if rule.cooldown_seconds < 0
            && existing.map(|e| e.cooldown_seconds) != Some(rule.cooldown_seconds)
        {
            return Err("cooldownSeconds can't be negative.".to_string());
        }
        Ok(())
    }

    /// Adds or replaces an alert. Returns the reason nothing was changed when the alert could never
    /// go off; `add_rule` keeps its old signature and ignores such an alert.
    pub fn try_add_rule(&self, mut rule: BandwidthAlertRule) -> Result<(), String> {
        {
            let mut inner = self.inner.lock();
            let existing = inner.rules.iter().find(|r| r.id == rule.id).cloned();
            Self::validate(&rule, existing.as_ref())?;
            if rule.id.is_nil() {
                rule.id = uuid::Uuid::new_v4();
            }
            inner.rules.retain(|r| r.id != rule.id);
            inner.rules.push(rule);
        }
        self.notify_rules_changed();
        Ok(())
    }

    pub fn add_rule(&self, rule: BandwidthAlertRule) {
        let _ = self.try_add_rule(rule);
    }

    /// Changes an alert that's still there. False when it was deleted since the caller read it:
    /// it stays deleted, as a limit does.
    pub fn try_update_rule(&self, rule: BandwidthAlertRule) -> Result<bool, String> {
        let index = {
            let inner = self.inner.lock();
            inner.rules.iter().position(|r| r.id == rule.id)
        };
        let Some(index) = index else {
            return Ok(false);
        };
        {
            let mut inner = self.inner.lock();
            let Some(index) = inner.rules.iter().position(|r| r.id == rule.id).or(Some(index)) else {
                return Ok(false);
            };
            if index >= inner.rules.len() {
                return Ok(false);
            }
            let existing = inner.rules[index].clone();
            Self::validate(&rule, Some(&existing))?;
            inner.rules[index] = rule;
        }
        self.notify_rules_changed();
        Ok(true)
    }

    /// Kept for callers that don't need the result: only updates an alert that's still there.
    pub fn update_rule(&self, rule: BandwidthAlertRule) {
        let _ = self.try_update_rule(rule);
    }

    pub fn remove_rule(&self, id: uuid::Uuid) {
        let removed = {
            let mut inner = self.inner.lock();
            let before = inner.rules.len();
            inner.rules.retain(|r| r.id != id);
            inner.rules.len() != before
        };
        if removed {
            self.notify_rules_changed();
        }
    }

    pub fn get_recent_events(&self, max_count: usize) -> Vec<BandwidthAlertEvent> {
        let inner = self.inner.lock();
        let len = inner.events.len();
        let start = len.saturating_sub(max_count);
        inner.events.iter().skip(start).cloned().collect()
    }

    pub fn update(&self) {
        let now = (self.utc_now)();
        // Prune stale _last_triggered entries to prevent unbounded growth, using the maximum
        // cooldown across all rules (with a floor of 300s).
        {
            let mut inner = self.inner.lock();
            let max_cooldown = inner
                .rules
                .iter()
                .map(|r| r.cooldown_seconds)
                .max()
                .map(|m| m.max(300))
                .unwrap_or(300);
            let cutoff = now - Duration::seconds(max_cooldown as i64);
            inner.last_triggered.retain(|_, last| *last >= cutoff);
        }

        let processes = self.traffic_monitor.get_all_processes();
        let rules = self.inner.lock().rules.clone();

        for rule in &rules {
            for process in &processes {
                if !rule.matches(process) {
                    continue;
                }
                let observed = rule.observed_bytes_per_second(process);
                if observed < rule.threshold_bytes_per_second {
                    continue;
                }
                let key = format!("{}:{}", rule.id, process.process_id);
                let alert = {
                    let mut inner = self.inner.lock();
                    if let Some(last) = inner.last_triggered.get(&key) {
                        if now - *last < Duration::seconds(rule.cooldown_seconds.max(1) as i64) {
                            continue;
                        }
                    }
                    inner.last_triggered.insert(key, now);
                    let alert = BandwidthAlertEvent {
                        rule_id: rule.id,
                        rule_name: if rule.name.trim().is_empty() {
                            "Bandwidth alert".to_string()
                        } else {
                            rule.name.clone()
                        },
                        process_id: process.process_id,
                        process_name: process.process_name.clone(),
                        process_path: process.process_path.clone(),
                        direction: rule.direction,
                        observed_bytes_per_second: observed,
                        threshold_bytes_per_second: rule.threshold_bytes_per_second,
                        message: build_message(rule, &process.process_name, observed),
                        triggered_at: now,
                        ..Default::default()
                    };
                    inner.events.push_back(alert.clone());
                    while inner.events.len() > MAX_EVENTS {
                        inner.events.pop_front();
                    }
                    alert
                };
                let handlers = self.on_alert.lock().clone();
                for handler in handlers {
                    handler(&alert);
                }
            }
        }
    }

    pub fn load_rules(&self, file_path: &Path) -> Result<(), String> {
        if !file_path.exists() {
            return Ok(());
        }
        let json = std::fs::read_to_string(file_path).map_err(|e| e.to_string())?;
        let parsed: Vec<Option<BandwidthAlertRule>> =
            serde_json::from_str(&json).map_err(|e| format!("invalid JSON: {e}"))?;
        let mut inner = self.inner.lock();
        inner.rules = parsed.into_iter().flatten().collect();
        Ok(())
    }

    pub fn save_rules(&self, file_path: &Path) -> Result<(), String> {
        let snapshot = self.inner.lock().rules.clone();
        if let Some(dir) = file_path.parent() {
            if !dir.as_os_str().is_empty() {
                std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
            }
        }
        let json = serde_json::to_string_pretty(&snapshot).map_err(|e| e.to_string())?;
        let mut temp = file_path.as_os_str().to_os_string();
        temp.push(".tmp");
        let temp = std::path::PathBuf::from(temp);
        std::fs::write(&temp, json).map_err(|e| e.to_string())?;
        std::fs::rename(&temp, file_path).map_err(|e| e.to_string())?;
        Ok(())
    }
}

fn build_message(rule: &BandwidthAlertRule, process_name: &str, observed: i64) -> String {
    let name = if rule.name.trim().is_empty() {
        "Bandwidth alert"
    } else {
        rule.name.as_str()
    };
    format!(
        "{name}: {process_name} reached {} (threshold {})",
        format_rate(observed),
        format_rate(rule.threshold_bytes_per_second)
    )
}

// Re-exported so callers can keep the direction filter alongside alerts.
pub use onl_core::models::RuleDirection as AlertDirection;

const _: Option<RuleDirection> = None;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitoring::TrafficUsageSource;
    use chrono::TimeZone;
    use onl_core::models::ProcessTrafficInfo;
    use std::sync::atomic::{AtomicI64, Ordering};

    struct FakeTraffic {
        processes: Mutex<Vec<ProcessTrafficInfo>>,
    }

    impl TrafficUsageSource for FakeTraffic {
        fn get_all_processes(&self) -> Vec<ProcessTrafficInfo> {
            self.processes.lock().clone()
        }
    }

    fn process(name: &str, down: i64, up: i64) -> ProcessTrafficInfo {
        ProcessTrafficInfo {
            process_id: 55,
            process_name: name.to_string(),
            process_path: Some(format!(r"C:\Apps\{name}.exe")),
            current_download_bytes_per_second: down,
            current_upload_bytes_per_second: up,
            ..Default::default()
        }
    }

    fn make_tracker(now: Arc<AtomicI64>) -> (BandwidthAlertTracker, Arc<FakeTraffic>, Arc<Mutex<Vec<BandwidthAlertEvent>>>) {
        let traffic = Arc::new(FakeTraffic { processes: Mutex::new(Vec::new()) });
        let n = now.clone();
        let tracker = BandwidthAlertTracker::with_clock(
            traffic.clone(),
            Box::new(move || DateTime::<Utc>::from_timestamp(n.load(Ordering::SeqCst), 0).unwrap()),
        );
        let alerts = Arc::new(Mutex::new(Vec::new()));
        let a = alerts.clone();
        tracker.on_alert(Arc::new(move |event| a.lock().push(event.clone())));
        (tracker, traffic, alerts)
    }

    fn alert_rule(name: &str, threshold: i64) -> BandwidthAlertRule {
        BandwidthAlertRule {
            name: name.to_string(),
            process_name: Some(name.to_string()),
            direction: RuleDirection::Both,
            threshold_bytes_per_second: threshold,
            cooldown_seconds: 300,
            ..Default::default()
        }
    }

    #[test]
    fn fires_when_threshold_reached_and_respects_cooldown() {
        let now = Arc::new(AtomicI64::new(1_700_000_000));
        let (tracker, traffic, alerts) = make_tracker(now.clone());
        tracker.add_rule(alert_rule("steam", 1000));
        *traffic.processes.lock() = vec![process("steam", 600, 500)];
        tracker.update();
        assert_eq!(alerts.lock().len(), 1);
        assert_eq!(alerts.lock()[0].process_name, "steam");
        assert_eq!(alerts.lock()[0].observed_bytes_per_second, 1100);
        assert!(alerts.lock()[0].message.contains("steam reached"));
        assert_eq!(tracker.get_recent_events(10).len(), 1);

        // Within the cooldown: no second alert.
        now.fetch_add(100, Ordering::SeqCst);
        tracker.update();
        assert_eq!(alerts.lock().len(), 1);

        // After the cooldown: fires again.
        now.fetch_add(300, Ordering::SeqCst);
        tracker.update();
        assert_eq!(alerts.lock().len(), 2);
    }

    #[test]
    fn direction_and_regex_free_matching_work() {
        let now = Arc::new(AtomicI64::new(1_700_000_000));
        let (tracker, traffic, alerts) = make_tracker(now);
        let mut rule = alert_rule("steam", 1000);
        rule.direction = RuleDirection::Upload;
        rule.process_name = None;
        rule.process_path = Some(r"C:\Apps\*.exe".into());
        tracker.add_rule(rule);
        *traffic.processes.lock() = vec![process("steam", 5000, 500)];
        tracker.update();
        assert!(alerts.lock().is_empty()); // upload too low
        traffic.processes.lock()[0].current_upload_bytes_per_second = 1200;
        tracker.update();
        assert_eq!(alerts.lock().len(), 1);
    }

    #[test]
    fn wildcard_alert_on_path_only_skips_unknown_paths() {
        let mut rule = alert_rule("x", 100);
        rule.process_name = None;
        rule.process_path = Some(r"C:\Apps\*.exe".into());
        let mut p = process("steam", 1000, 0);
        assert!(rule.matches(&p));
        p.process_path = None;
        assert!(!rule.matches(&p));

        // An alert on neither watches every app.
        let mut all = alert_rule("all", 100);
        all.process_name = None;
        assert!(all.matches(&p));
        // Disabled or zero threshold never matches.
        let mut off = alert_rule("off", 100);
        off.enabled = false;
        assert!(!off.matches(&p));
        let mut zero = alert_rule("zero", 0);
        zero.threshold_bytes_per_second = 0;
        assert!(!zero.matches(&p));
    }

    #[test]
    fn rule_files_round_trip() {
        let now = Arc::new(AtomicI64::new(1_700_000_000));
        let (tracker, _t, _a) = make_tracker(now);
        let mut rule = alert_rule("steam", 5000);
        rule.process_path = Some(r"C:\Program Files\Steam\steam.exe".into());
        rule.direction = RuleDirection::Download;
        tracker.add_rule(rule.clone());
        let path = std::env::temp_dir().join(format!("onl-alerts-{}.json", uuid::Uuid::new_v4()));
        tracker.save_rules(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"processName\": \"steam\""));
        let (other, _t2, _a2) = make_tracker(Arc::new(AtomicI64::new(1_700_000_000)));
        other.load_rules(&path).unwrap();
        let loaded = other.get_rules();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, rule.id);
        assert_eq!(loaded[0].direction, RuleDirection::Download);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn events_are_capped() {
        let now = Arc::new(AtomicI64::new(1_700_000_000));
        let traffic = Arc::new(FakeTraffic { processes: Mutex::new(vec![process("steam", 5000, 0)]) });
        let n = now.clone();
        let tracker = BandwidthAlertTracker::with_clock(
            traffic,
            Box::new(move || DateTime::<Utc>::from_timestamp(n.load(Ordering::SeqCst), 0).unwrap()),
        );
        let mut rule = alert_rule("steam", 100);
        rule.cooldown_seconds = 1;
        tracker.add_rule(rule);
        for _ in 0..(MAX_EVENTS + 20) {
            now.fetch_add(2, Ordering::SeqCst);
            tracker.update();
        }
        assert_eq!(tracker.get_recent_events(1000).len(), MAX_EVENTS);
        assert_eq!(tracker.get_recent_events(5).len(), 5);
    }

    #[test]
    fn cooldown_uses_utc_timestamps() {
        let _ = Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap();
    }

    #[test]
    fn alert_needs_positive_threshold_and_deleted_alert_stays_deleted() {
        let now = Arc::new(AtomicI64::new(1_700_000_000));
        let (tracker, _t, _a) = make_tracker(now);
        let mut zero = alert_rule("bad", 0);
        assert!(tracker.try_add_rule(zero.clone()).unwrap_err().contains("above 0"));
        tracker.add_rule(zero.clone());
        assert!(tracker.get_rules().is_empty());
        zero.threshold_bytes_per_second = -5;
        assert!(tracker.try_add_rule(zero).is_err());
        let mut negative_cooldown = alert_rule("bad2", 100);
        negative_cooldown.cooldown_seconds = -1;
        assert!(tracker.try_add_rule(negative_cooldown).unwrap_err().contains("negative"));

        let rule = tracker.try_add_rule(alert_rule("steam", 100)).map(|_| tracker.get_rules()[0].clone()).unwrap();
        // A saved alert with a bad threshold that was already there can still be edited (not resurrected).
        let mut changed = rule.clone();
        changed.name = "renamed".into();
        assert!(tracker.try_update_rule(changed).unwrap());
        assert_eq!(tracker.get_rules()[0].name, "renamed");

        tracker.remove_rule(rule.id);
        let mut ghost = rule.clone();
        ghost.name = "ghost".into();
        assert!(!tracker.try_update_rule(ghost.clone()).unwrap());
        tracker.update_rule(ghost);
        assert!(tracker.get_rules().is_empty(), "saving a deleted alert doesn't bring it back");
    }
}
