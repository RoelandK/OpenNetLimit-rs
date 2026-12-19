use crate::clock::monotonic_ms;
use crate::monitoring::TrafficUsageSource;
use crate::rules::rule_engine::RuleEngine;
use chrono::{DateTime, Datelike, Days, Local, NaiveDate};
use onl_core::models::{
    BandwidthRule, ProcessTrafficInfo, QuotaAction, QuotaPeriod, RuleAction,
};
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use uuid::Uuid;

pub type QuotaEventHandler = Arc<dyn Fn(&str, &QuotaState) + Send + Sync>;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuotaState {
    #[serde(default)]
    pub rule_id: Uuid,
    /// The rule's service, else its process name, else its path.
    #[serde(default)]
    pub process_name: String,
    #[serde(default)]
    pub process_path: Option<String>,
    /// The service the rule is on, when it's on one.
    #[serde(default)]
    pub service_name: Option<String>,
    #[serde(default)]
    pub limit_bytes: i64,
    #[serde(default)]
    pub used_bytes: i64,
    #[serde(default)]
    pub baseline_bytes: i64,
    #[serde(default)]
    pub period: QuotaPeriod,
    #[serde(default)]
    pub action: QuotaAction,
    #[serde(default)]
    pub warning_percent: i32,
    #[serde(default)]
    pub is_exceeded: bool,
    #[serde(default)]
    pub warning_notified: bool,
    #[serde(default)]
    pub exceeded_notified: bool,
    #[serde(default)]
    pub percent_used: i32,

    /// The limit in force when the quota was used up. Only a higher limit lifts it.
    #[serde(skip)]
    pub(crate) used_up_at_limit_bytes: i64,
    /// How many times the rule had been turned off when this count started.
    #[serde(skip)]
    pub(crate) stops: i64,
    /// The first day of the period this use belongs to.
    #[serde(skip)]
    pub(crate) period_start: NaiveDate,
    /// What the apps had sent and received at the last update, or None before the first.
    #[serde(skip)]
    pub(crate) total_at_last_update: Option<i64>,
    /// Whether the rule applied on the network at the last update.
    #[serde(skip)]
    pub(crate) applied_at_last_update: bool,
}

impl Default for QuotaState {
    fn default() -> Self {
        Self {
            rule_id: Uuid::nil(),
            process_name: String::new(),
            process_path: None,
            service_name: None,
            limit_bytes: 0,
            used_bytes: 0,
            baseline_bytes: 0,
            period: QuotaPeriod::Daily,
            action: QuotaAction::Throttle,
            warning_percent: 0,
            is_exceeded: false,
            warning_notified: false,
            exceeded_notified: false,
            percent_used: 0,
            used_up_at_limit_bytes: 0,
            stops: 0,
            period_start: NaiveDate::default(),
            total_at_last_update: None,
            applied_at_last_update: false,
        }
    }
}

impl QuotaState {
    pub fn percent_used(&self) -> i32 {
        if self.limit_bytes > 0 {
            ((self.used_bytes.saturating_mul(100)) / self.limit_bytes) as i32
        } else {
            0
        }
    }

    /// Whether this state still counts the apps `rule` matches.
    pub fn is_for(&self, rule: &BandwidthRule) -> bool {
        let display = rule
            .service_name
            .as_deref()
            .or(rule.process_name.as_deref())
            .or(rule.process_path.as_deref())
            .unwrap_or("");
        self.process_name.eq_ignore_ascii_case(display)
            && opt_eq_ignore_case(&self.process_path, &rule.process_path)
            && opt_eq_ignore_case(&self.service_name, &rule.service_name)
    }

    fn copy(&self) -> QuotaState {
        let mut copy = QuotaState {
            rule_id: self.rule_id,
            process_name: self.process_name.clone(),
            process_path: self.process_path.clone(),
            service_name: self.service_name.clone(),
            limit_bytes: self.limit_bytes,
            used_bytes: self.used_bytes,
            baseline_bytes: self.baseline_bytes,
            period: self.period,
            action: self.action,
            warning_percent: self.warning_percent,
            is_exceeded: self.is_exceeded,
            warning_notified: self.warning_notified,
            exceeded_notified: self.exceeded_notified,
            percent_used: self.percent_used(),
            used_up_at_limit_bytes: self.used_up_at_limit_bytes,
            stops: self.stops,
            period_start: self.period_start,
            total_at_last_update: self.total_at_last_update,
            applied_at_last_update: self.applied_at_last_update,
        };
        copy.sync_percent();
        copy
    }

    fn sync_percent(&mut self) {
        self.percent_used = self.percent_used();
    }
}

fn opt_eq_ignore_case(a: &Option<String>, b: &Option<String>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    }
}

/// A quota's use in its period, kept in `quotas.json` across a restart of the service.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SavedQuota {
    pub rule_id: Uuid,
    /// The rule's service, else its process name, else its path.
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub service_name: Option<String>,
    pub period: QuotaPeriod,
    /// The first day of the period `used_bytes` was used in.
    pub period_start: NaiveDate,
    pub used_bytes: i64,
    pub is_exceeded: bool,
    /// The limit in force when the quota was used up. Only a higher limit lifts it.
    pub used_up_at_limit_bytes: i64,
    pub warning_notified: bool,
    pub exceeded_notified: bool,
}

impl Default for SavedQuota {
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

struct QuotaTrackerInner {
    quotas: HashMap<Uuid, QuotaState>,
    /// States of rules removed lately, so a rule put back carries on with what it had used.
    removed: HashMap<Uuid, QuotaState>,
    /// Quota states saved before the service restarted, waiting for the first update.
    saved: HashMap<Uuid, SavedQuota>,
    /// Saved quotas whose rule wasn't there at the first update.
    unclaimed: HashMap<Uuid, SavedQuota>,
    started: bool,
    last_update_ms: Option<i64>,
    /// Whether a Block or Throttle quota still had traffic left at the last update.
    can_run_out: bool,
}

const MAX_REMOVED: usize = 256;
/// How often `update_if_due` checks while a Block or Throttle quota has traffic left.
pub const CHECK_EVERY_NEAR_A_CAP_MS: i64 = 1000;
/// How often it checks otherwise, for warnings and usage on the Rules tab.
pub const CHECK_EVERY_MS: i64 = 30_000;

enum NoticeKind {
    Warning,
    Exceeded,
}

pub struct QuotaTracker {
    inner: Mutex<QuotaTrackerInner>,
    rule_engine: Arc<RuleEngine>,
    traffic_monitor: Arc<dyn TrafficUsageSource>,
    now_ms: Box<dyn Fn() -> i64 + Send + Sync>,
    local_now: Box<dyn Fn() -> DateTime<Local> + Send + Sync>,
    warning_handlers: Mutex<Vec<QuotaEventHandler>>,
    exceeded_handlers: Mutex<Vec<QuotaEventHandler>>,
}

impl QuotaTracker {
    pub fn new(rule_engine: Arc<RuleEngine>, traffic_monitor: Arc<dyn TrafficUsageSource>) -> Self {
        Self::with_clock(
            rule_engine,
            traffic_monitor,
            Box::new(monotonic_ms),
            Box::new(Local::now),
        )
    }

    pub fn with_clock(
        rule_engine: Arc<RuleEngine>,
        traffic_monitor: Arc<dyn TrafficUsageSource>,
        now_ms: Box<dyn Fn() -> i64 + Send + Sync>,
        local_now: Box<dyn Fn() -> DateTime<Local> + Send + Sync>,
    ) -> Self {
        Self {
            inner: Mutex::new(QuotaTrackerInner {
                quotas: HashMap::new(),
                removed: HashMap::new(),
                saved: HashMap::new(),
                unclaimed: HashMap::new(),
                started: false,
                last_update_ms: None,
                can_run_out: false,
            }),
            rule_engine,
            traffic_monitor,
            now_ms,
            local_now,
            warning_handlers: Mutex::new(Vec::new()),
            exceeded_handlers: Mutex::new(Vec::new()),
        }
    }

    pub fn on_quota_warning(&self, handler: QuotaEventHandler) {
        self.warning_handlers.lock().push(handler);
    }

    pub fn on_quota_exceeded(&self, handler: QuotaEventHandler) {
        self.exceeded_handlers.lock().push(handler);
    }

    /// Takes the quota states saved before the service restarted. Ignored once an update has run.
    pub fn restore(&self, saved: &[Option<SavedQuota>]) {
        let mut inner = self.inner.lock();
        if inner.started {
            return;
        }
        for quota in saved.iter().flatten() {
            inner.saved.insert(quota.rule_id, quota.clone());
        }
    }

    /// What each quota has used in its period, for `restore` after a restart.
    pub fn save_states(&self) -> Vec<SavedQuota> {
        let mut inner = self.inner.lock();
        let now = (self.local_now)();
        let ended: Vec<Uuid> = inner
            .unclaimed
            .values()
            .filter(|q| q.period_start != period_start_of(q.period, now.date_naive()))
            .map(|q| q.rule_id)
            .collect();
        for id in ended {
            inner.unclaimed.remove(&id);
        }
        let mut result: Vec<SavedQuota> = inner.unclaimed.values().cloned().collect();
        for state in inner.quotas.values() {
            result.push(SavedQuota {
                rule_id: state.rule_id,
                process_name: Some(state.process_name.clone()),
                process_path: state.process_path.clone(),
                service_name: state.service_name.clone(),
                period: state.period,
                period_start: state.period_start,
                used_bytes: state.used_bytes,
                is_exceeded: state.is_exceeded,
                used_up_at_limit_bytes: state.used_up_at_limit_bytes,
                warning_notified: state.warning_notified,
                exceeded_notified: state.exceeded_notified,
            });
        }
        result.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));
        result
    }

    /// Runs `update` when it's due: every second while a Block or Throttle quota has traffic
    /// left, and every 30 seconds otherwise. Returns whether it ran.
    pub fn update_if_due(&self) -> bool {
        {
            let inner = self.inner.lock();
            let every = if inner.can_run_out {
                CHECK_EVERY_NEAR_A_CAP_MS
            } else {
                CHECK_EVERY_MS
            };
            if let Some(last) = inner.last_update_ms {
                if (self.now_ms)() - last < every {
                    return false;
                }
            }
        }
        self.update();
        true
    }

    pub fn update(&self) {
        let mut notices: Vec<(NoticeKind, String, QuotaState)> = Vec::new();
        {
            let mut inner = self.inner.lock();
            self.update_locked(&mut inner, &mut notices);
        }
        for (kind, name, state) in notices {
            let handlers = match kind {
                NoticeKind::Warning => self.warning_handlers.lock().clone(),
                NoticeKind::Exceeded => self.exceeded_handlers.lock().clone(),
            };
            for handler in handlers {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler(&name, &state)));
                if result.is_err() {
                    eprintln!("A quota alert handler for {name} failed");
                }
            }
        }
    }

    fn update_locked(&self, inner: &mut QuotaTrackerInner, notices: &mut Vec<(NoticeKind, String, QuotaState)>) {
        let (all_rules, quota_stops) = self.rule_engine.get_all_rules_with_quota_stops();
        let network = self.rule_engine.network();
        let rules: Vec<BandwidthRule> = all_rules.iter().filter(|r| counts(r)).cloned().collect();
        let processes = self.traffic_monitor.get_usage_totals();
        let now = (self.local_now)();
        let today = now.date_naive();
        let first_update = !inner.started;
        inner.started = true;
        inner.last_update_ms = Some((self.now_ms)());
        inner.can_run_out = false;

        let live: HashSet<Uuid> = rules.iter().map(|r| r.id).collect();
        let existing: HashSet<Uuid> = all_rules.iter().map(|r| r.id).collect();
        let quota_ids: Vec<Uuid> = inner.quotas.keys().copied().collect();
        for rule_id in quota_ids {
            // Only a deleted rule's use is kept for it coming back. Turning a cap, or its rule,
            // off and on again starts it over, which is how a used-up cap gets reset by hand.
            if !live.contains(&rule_id) && !existing.contains(&rule_id) {
                if let Some(gone) = inner.quotas.remove(&rule_id) {
                    if inner.removed.len() >= MAX_REMOVED {
                        inner.removed.clear();
                    }
                    inner.removed.insert(rule_id, gone);
                }
            }
        }
        // A deleted rule back in the list with its cap not counting was in effect turned off,
        // so turning it on later starts its cap over too.
        let stale_removed: Vec<Uuid> = inner
            .removed
            .keys()
            .filter(|id| existing.contains(id) && !live.contains(id))
            .copied()
            .collect();
        for id in stale_removed {
            inner.removed.remove(&id);
        }

        for rule in &rules {
            let total_bytes = usage_of(rule, &processes);
            let stops = quota_stops.get(&rule.id).copied().unwrap_or(0);

            if !inner.quotas.contains_key(&rule.id) {
                if let Some(kept) = inner.removed.remove(&rule.id) {
                    if kept.is_for(rule) && kept.stops == stops {
                        inner.quotas.insert(rule.id, kept);
                    }
                }
            }

            // A rule added later, pointed at a different app, or turned off and on again since
            // the last update counts from now. At the first update, a quota saved before the
            // restart carries on from what it had used.
            let needs_new = match inner.quotas.get(&rule.id) {
                Some(current) => !(current.is_for(rule) && current.stops == stops),
                None => true,
            };
            if needs_new {
                let state = if first_update {
                    restored_state(rule, stops, today, &inner.saved)
                        .unwrap_or_else(|| new_state(rule, 0, stops, today))
                } else {
                    new_state(rule, total_bytes, stops, today)
                };
                inner.quotas.insert(rule.id, state);
            }

            let quota = rule.quota.as_ref().expect("quota rules have a quota");
            let state = inner.quotas.get_mut(&rule.id).expect("state was just ensured");

            let raised_past_used_up = quota.limit_bytes > state.used_up_at_limit_bytes;
            let levels_changed = quota.limit_bytes != state.limit_bytes
                || quota.warning_percent != state.warning_percent;
            state.limit_bytes = quota.limit_bytes;
            // A cap on a rule that follows the network counts only what the apps used while the
            // rule applied. Off the rule's network, traffic raises the baseline instead.
            if let Some(last) = state.total_at_last_update {
                if !state.applied_at_last_update && total_bytes > last {
                    state.baseline_bytes = state.baseline_bytes.saturating_add(total_bytes - last);
                }
            }
            state.total_at_last_update = Some(total_bytes);
            state.applied_at_last_update = rule.applies_on(network.as_ref());
            state.used_bytes = total_bytes - state.baseline_bytes;
            // A quota moved to another period keeps its use, now as the new period's.
            if state.period != quota.period {
                state.period_start = period_start_of(quota.period, today);
            }
            state.period = quota.period;
            state.warning_percent = quota.warning_percent;
            state.action = quota.on_exceeded;
            state.sync_percent();

            // Only a limit above the one the quota ran out at gives a used-up app its traffic
            // back.
            if state.is_exceeded {
                if raised_past_used_up && state.percent_used() < 100 {
                    state.is_exceeded = false;
                    state.exceeded_notified = false;
                    state.warning_notified = false;
                }
            } else if levels_changed && state.percent_used() < state.warning_percent {
                state.warning_notified = false;
            }

            let percent = state.percent_used();
            if percent >= 100 && !state.exceeded_notified {
                state.is_exceeded = true;
                state.used_up_at_limit_bytes = state.limit_bytes;
                state.exceeded_notified = true;
                // A warning that it's nearly used up would only come after this one.
                state.warning_notified = true;
                state.sync_percent();
                notices.push((NoticeKind::Exceeded, display_name(rule), state.copy()));
            } else if percent >= quota.warning_percent && !state.warning_notified {
                state.warning_notified = true;
                state.sync_percent();
                notices.push((NoticeKind::Warning, display_name(rule), state.copy()));
            }

            if !state.is_exceeded && state.action != QuotaAction::WarnOnly {
                inner.can_run_out = true;
            }
        }

        // A quota whose rule doesn't count at the first update, like one turned off, starts over.
        // One whose rule isn't there at all is kept for the rule coming back at a restart.
        if first_update {
            let saved: Vec<SavedQuota> = inner.saved.values().cloned().collect();
            for quota in saved {
                inner.unclaimed.insert(quota.rule_id, quota);
            }
            inner.saved.clear();
        }
        let claimed: Vec<Uuid> = inner.unclaimed.keys().filter(|id| existing.contains(id)).copied().collect();
        for id in claimed {
            inner.unclaimed.remove(&id);
        }
    }

    /// The state of the first quota on `process_name`.
    pub fn get_quota_state_by_process(&self, process_name: &str) -> Option<QuotaState> {
        let inner = self.inner.lock();
        inner
            .quotas
            .values()
            .find(|s| s.process_name.eq_ignore_ascii_case(process_name))
            .map(|s| s.copy())
    }

    pub fn get_quota_state(&self, rule_id: Uuid) -> Option<QuotaState> {
        self.inner.lock().quotas.get(&rule_id).map(|s| s.copy())
    }

    pub fn get_all_quota_states(&self) -> Vec<QuotaState> {
        self.inner.lock().quotas.values().map(|s| s.copy()).collect()
    }

    pub fn reset_period(&self, period: QuotaPeriod) {
        let mut inner = self.inner.lock();
        // Quotas that ran out have their traffic back, so the next check is due at once.
        inner.last_update_ms = None;
        let processes = self.traffic_monitor.get_usage_totals();
        let rules = self.rule_engine.get_all_rules();
        let now = (self.local_now)();
        let today = now.date_naive();

        // A removed rule's use belongs to the period that just ended.
        let removed_ended: Vec<Uuid> = inner
            .removed
            .iter()
            .filter(|(_, s)| s.period == period)
            .map(|(id, _)| *id)
            .collect();
        for id in removed_ended {
            inner.removed.remove(&id);
        }

        let state_ids: Vec<Uuid> = inner
            .quotas
            .iter()
            .filter(|(_, s)| s.period == period)
            .map(|(id, _)| *id)
            .collect();
        for state_id in state_ids {
            let Some(rule) = rules.iter().find(|r| r.id == state_id) else {
                // Its rule went after the last update. A baseline of 0 would charge the apps'
                // whole history if the rule came back, so drop it instead.
                inner.quotas.remove(&state_id);
                continue;
            };
            let current_total = usage_of(rule, &processes);
            if let Some(state) = inner.quotas.get_mut(&state_id) {
                state.baseline_bytes = current_total;
                state.total_at_last_update = Some(current_total);
                state.period_start = period_start_of(period, today);
                state.used_bytes = 0;
                state.is_exceeded = false;
                state.warning_notified = false;
                state.exceeded_notified = false;
                state.percent_used = 0;
            }
        }
    }
}

/// Whether the rule's quota counts: it's on, with a quota and something to match.
pub fn counts(rule: &BandwidthRule) -> bool {
    rule.enabled
        && rule.quota.is_some()
        && (rule.service_name.is_some() || rule.process_name.is_some() || rule.process_path.is_some())
}

/// The first day of the quota period `now` falls in: that day, that week's Monday, or the
/// first of that month. Periods reset at midnight on those days.
pub fn period_start_of(period: QuotaPeriod, today: NaiveDate) -> NaiveDate {
    match period {
        QuotaPeriod::Weekly => {
            let back = (today.weekday().num_days_from_sunday() + 6) % 7;
            today.checked_sub_days(Days::new(back as u64)).unwrap_or(today)
        }
        QuotaPeriod::Monthly => NaiveDate::from_ymd_opt(today.year(), today.month(), 1).unwrap_or(today),
        QuotaPeriod::Daily => today,
    }
}

/// The quota periods that started after `last_check`, up to and including `now`, so a check
/// that comes late (the PC slept through a Monday or the 1st) still ends the week or month.
/// None when the clock went back.
pub fn periods_started_since(last_check: NaiveDate, now: NaiveDate) -> Vec<QuotaPeriod> {
    [QuotaPeriod::Daily, QuotaPeriod::Weekly, QuotaPeriod::Monthly]
        .into_iter()
        .filter(|period| period_start_of(*period, now) > period_start_of(*period, last_check))
        .collect()
}

/// What the processes the rule covers sent and received.
fn usage_of(rule: &BandwidthRule, processes: &[ProcessTrafficInfo]) -> i64 {
    processes
        .iter()
        .filter(|p| {
            rule.matches_process_services(&p.process_name, p.process_path.as_deref(), p.services.as_deref())
        })
        .fold(0i64, |total, p| {
            total.saturating_add(p.total_bytes_received.saturating_add(p.total_bytes_sent))
        })
}

fn display_name(rule: &BandwidthRule) -> String {
    rule.service_name
        .clone()
        .or_else(|| rule.process_name.clone())
        .or_else(|| rule.process_path.clone())
        .unwrap_or_default()
}

fn new_state(rule: &BandwidthRule, baseline_bytes: i64, stops: i64, today: NaiveDate) -> QuotaState {
    let quota = rule.quota.as_ref().expect("quota rules have a quota");
    QuotaState {
        rule_id: rule.id,
        process_name: display_name(rule),
        process_path: rule.process_path.clone(),
        service_name: rule.service_name.clone(),
        baseline_bytes,
        period: quota.period,
        period_start: period_start_of(quota.period, today),
        stops,
        ..Default::default()
    }
}

/// The state `rule`'s quota had before the service restarted, or None when none was saved, the
/// rule now counts other apps or another period, or that period has ended.
fn restored_state(
    rule: &BandwidthRule,
    stops: i64,
    today: NaiveDate,
    saved: &HashMap<Uuid, SavedQuota>,
) -> Option<QuotaState> {
    let quota = rule.quota.as_ref()?;
    let saved = saved.get(&rule.id)?;
    let process_name = saved.process_name.as_ref()?;
    if saved.used_bytes < 0
        || saved.period != quota.period
        || saved.period_start != period_start_of(saved.period, today)
    {
        return None;
    }
    let state = QuotaState {
        rule_id: rule.id,
        process_name: process_name.clone(),
        process_path: saved.process_path.clone(),
        service_name: saved.service_name.clone(),
        // Its use so far goes below zero in the baseline, so it adds to what's counted from the restart.
        baseline_bytes: -saved.used_bytes,
        period: saved.period,
        period_start: saved.period_start,
        is_exceeded: saved.is_exceeded,
        used_up_at_limit_bytes: saved.used_up_at_limit_bytes,
        warning_notified: saved.warning_notified,
        exceeded_notified: saved.exceeded_notified,
        stops,
        ..Default::default()
    };
    state.is_for(rule).then_some(state)
}

/// Sums traffic totals for the quota's rule, exposed for tests and other trackers.
pub fn total_bytes_for(rule: &BandwidthRule, processes: &[ProcessTrafficInfo]) -> i64 {
    usage_of(rule, processes)
}

// Keep RuleAction referenced so the module's imports stay complete for rule parsing helpers.
const _: Option<RuleAction> = None;

#[cfg(test)]
mod tests {
    use super::*;
    use onl_core::models::{QuotaConfig, RuleDirection};
    use std::sync::atomic::{AtomicI64, Ordering};

    struct FakeTraffic {
        processes: Mutex<Vec<ProcessTrafficInfo>>,
    }

    impl FakeTraffic {
        fn new() -> Arc<Self> {
            Arc::new(Self { processes: Mutex::new(Vec::new()) })
        }

        fn set(&self, processes: Vec<ProcessTrafficInfo>) {
            *self.processes.lock() = processes;
        }
    }

    impl TrafficUsageSource for FakeTraffic {
        fn get_all_processes(&self) -> Vec<ProcessTrafficInfo> {
            self.processes.lock().clone()
        }
    }

    fn process(name: &str, received: i64, sent: i64) -> ProcessTrafficInfo {
        ProcessTrafficInfo {
            process_id: 10,
            process_name: name.to_string(),
            total_bytes_received: received,
            total_bytes_sent: sent,
            ..Default::default()
        }
    }

    fn local(y: i32, m: u32, d: u32, h: u32) -> DateTime<Local> {
        use chrono::TimeZone;
        Local.with_ymd_and_hms(y, m, d, h, 0, 0).single().unwrap()
    }

    fn make_tracker(engine: Arc<RuleEngine>, traffic: Arc<FakeTraffic>, now: Arc<AtomicI64>, clock: Arc<Mutex<DateTime<Local>>>) ->
        (QuotaTracker, Arc<Mutex<DateTime<Local>>>)
    {
        let now2 = now.clone();
        let clock2 = clock.clone();
        let t = QuotaTracker::with_clock(
            engine,
            traffic,
            Box::new(move || now2.load(Ordering::SeqCst)),
            Box::new(move || *clock2.lock()),
        );
        (t, clock)
    }

    fn quota_rule(name: &str, limit: i64) -> BandwidthRule {
        let mut r = BandwidthRule::default();
        r.name = name.to_string();
        r.process_name = Some(name.to_string());
        r.action = RuleAction::Limit;
        r.direction = RuleDirection::Both;
        r.quota = Some(QuotaConfig {
            limit_bytes: limit,
            period: QuotaPeriod::Daily,
            on_exceeded: QuotaAction::Block,
            throttle_bytes_per_second: 10_000,
            warning_percent: 80,
        });
        r
    }

    #[test]
    fn period_start_math() {
        // 2025-01-05 is a Sunday; that week's Monday is 2024-12-30.
        let sunday = NaiveDate::from_ymd_opt(2025, 1, 5).unwrap();
        assert_eq!(period_start_of(QuotaPeriod::Daily, sunday), sunday);
        assert_eq!(period_start_of(QuotaPeriod::Weekly, sunday), NaiveDate::from_ymd_opt(2024, 12, 30).unwrap());
        let monday = NaiveDate::from_ymd_opt(2025, 1, 6).unwrap();
        assert_eq!(period_start_of(QuotaPeriod::Weekly, monday), monday);
        assert_eq!(period_start_of(QuotaPeriod::Monthly, sunday), NaiveDate::from_ymd_opt(2025, 1, 1).unwrap());
        // From the previous week (whose Monday was 2024-12-23), all three periods have started.
        let periods = periods_started_since(NaiveDate::from_ymd_opt(2024, 12, 29).unwrap(), sunday);
        assert_eq!(periods, vec![QuotaPeriod::Daily, QuotaPeriod::Weekly, QuotaPeriod::Monthly]);
        // Within the same week only the day has started.
        assert_eq!(
            periods_started_since(NaiveDate::from_ymd_opt(2025, 1, 1).unwrap(), sunday),
            vec![QuotaPeriod::Daily]
        );
    }

    #[test]
    fn tracks_usage_warns_and_exceeds() {
        let engine = Arc::new(RuleEngine::new());
        let rule = engine.add_rule(quota_rule("steam", 1000)).unwrap();
        let traffic = FakeTraffic::new();
        let now = Arc::new(AtomicI64::new(0));
        let clock = Arc::new(Mutex::new(local(2025, 1, 6, 10)));
        let (tracker, _clock) = make_tracker(engine.clone(), traffic.clone(), now, clock);

        let warnings = Arc::new(Mutex::new(Vec::new()));
        let w = warnings.clone();
        tracker.on_quota_warning(Arc::new(move |name, state| w.lock().push((name.to_string(), state.percent_used()))));
        let exceeded = Arc::new(Mutex::new(Vec::new()));
        let e = exceeded.clone();
        tracker.on_quota_exceeded(Arc::new(move |name, state| e.lock().push((name.to_string(), state.is_exceeded))));

        traffic.set(vec![process("steam", 700, 0)]);
        tracker.update();
        assert_eq!(tracker.get_quota_state(rule.id).unwrap().used_bytes, 700);
        assert!(warnings.lock().is_empty());
        assert!(!tracker.get_quota_state(rule.id).unwrap().is_exceeded);

        traffic.set(vec![process("steam", 800, 100)]);
        tracker.update();
        assert_eq!(warnings.lock().len(), 1);
        assert_eq!(warnings.lock()[0], ("steam".to_string(), 90));
        assert!(!tracker.get_quota_state(rule.id).unwrap().is_exceeded);

        traffic.set(vec![process("steam", 1000, 100)]);
        tracker.update();
        let state = tracker.get_quota_state(rule.id).unwrap();
        assert!(state.is_exceeded);
        assert_eq!(state.used_up_at_limit_bytes, 1000);
        assert_eq!(exceeded.lock().len(), 1);
        // Warning not sent again after it was exceeded.
        assert_eq!(warnings.lock().len(), 1);
    }

    #[test]
    fn limit_change_and_rule_stop_rules() {
        let engine = Arc::new(RuleEngine::new());
        let rule = engine.add_rule(quota_rule("steam", 1000)).unwrap();
        let traffic = FakeTraffic::new();
        let now = Arc::new(AtomicI64::new(0));
        let clock = Arc::new(Mutex::new(local(2025, 1, 6, 10)));
        let (tracker, _clock) = make_tracker(engine.clone(), traffic.clone(), now, clock);

        traffic.set(vec![process("steam", 1200, 0)]);
        tracker.update();
        assert!(tracker.get_quota_state(rule.id).unwrap().is_exceeded);

        // A higher limit gives a used-up app its traffic back.
        let mut raised = rule.clone();
        raised.quota.as_mut().unwrap().limit_bytes = 2000;
        engine.update_rule(raised.clone()).unwrap();
        tracker.update();
        let state = tracker.get_quota_state(rule.id).unwrap();
        assert!(!state.is_exceeded);
        assert_eq!(state.used_bytes, 1200);

        // Turning the rule off and on again starts its cap over.
        let mut off = raised.clone();
        off.enabled = false;
        engine.update_rule(off).unwrap();
        tracker.update();
        engine.update_rule(raised).unwrap();
        tracker.update();
        let state = tracker.get_quota_state(rule.id).unwrap();
        assert_eq!(state.used_bytes, 0);
        assert!(!state.is_exceeded);

        // A removed rule's state comes back when the rule is added back.
        traffic.set(vec![process("steam", 1700, 0)]);
        tracker.update();
        let after_off = tracker.get_quota_state(rule.id).unwrap();
        assert_eq!(after_off.used_bytes, 500);
        engine.remove_rule(rule.id);
        tracker.update();
        assert!(tracker.get_quota_state(rule.id).is_none());
        engine.add_rule(rule.clone()).unwrap();
        tracker.update();
        assert_eq!(tracker.get_quota_state(rule.id).unwrap().used_bytes, 500);
    }

    #[test]
    fn reset_period_clears_usage() {
        let engine = Arc::new(RuleEngine::new());
        let rule = engine.add_rule(quota_rule("steam", 1000)).unwrap();
        let traffic = FakeTraffic::new();
        let now = Arc::new(AtomicI64::new(0));
        let clock = Arc::new(Mutex::new(local(2025, 1, 6, 10)));
        let (tracker, clock_ref) = make_tracker(engine.clone(), traffic.clone(), now, clock);
        traffic.set(vec![process("steam", 1500, 0)]);
        tracker.update();
        assert!(tracker.get_quota_state(rule.id).unwrap().is_exceeded);
        *clock_ref.lock() = local(2025, 1, 7, 0);
        tracker.reset_period(QuotaPeriod::Daily);
        let state = tracker.get_quota_state(rule.id).unwrap();
        assert_eq!(state.used_bytes, 0);
        assert!(!state.is_exceeded);
        assert_eq!(state.period_start, NaiveDate::from_ymd_opt(2025, 1, 7).unwrap());
    }

    #[test]
    fn saved_state_carries_over_a_restart() {
        let today = local(2025, 1, 6, 10).date_naive();
        let rule = rule_with_id(quota_rule("steam", 1000));
        let saved = SavedQuota {
            rule_id: rule.id,
            process_name: Some("steam".into()),
            process_path: None,
            service_name: None,
            period: QuotaPeriod::Daily,
            period_start: today,
            used_bytes: 900,
            is_exceeded: false,
            used_up_at_limit_bytes: 0,
            warning_notified: true,
            exceeded_notified: false,
        };

        let engine = Arc::new(RuleEngine::new());
        engine.add_rule(rule.clone()).unwrap();
        let traffic = FakeTraffic::new();
        traffic.set(vec![process("steam", 150, 0)]);
        let now = Arc::new(AtomicI64::new(0));
        let clock = Arc::new(Mutex::new(local(2025, 1, 6, 11)));
        let (tracker, _clock) = make_tracker(engine.clone(), traffic.clone(), now.clone(), clock);
        tracker.restore(&[Some(saved.clone())]);
        tracker.update();
        let state = tracker.get_quota_state(rule.id).unwrap();
        // 900 before the restart plus 150 since = 1050, past the 1000 cap.
        assert_eq!(state.used_bytes, 1050);
        assert!(state.is_exceeded);

        // A saved state from an ended period is not carried over.
        let engine2 = Arc::new(RuleEngine::new());
        engine2.add_rule(rule.clone()).unwrap();
        let traffic2 = FakeTraffic::new();
        traffic2.set(vec![process("steam", 150, 0)]);
        let now2 = Arc::new(AtomicI64::new(0));
        let clock2 = Arc::new(Mutex::new(local(2025, 1, 7, 11)));
        let (tracker2, _c2) = make_tracker(engine2, traffic2, now2, clock2);
        let mut old = saved.clone();
        old.period_start = NaiveDate::from_ymd_opt(2025, 1, 6).unwrap();
        tracker2.restore(&[Some(old)]);
        tracker2.update();
        assert_eq!(tracker2.get_quota_state(rule.id).unwrap().used_bytes, 150);
    }

    fn rule_with_id(mut rule: BandwidthRule) -> BandwidthRule {
        rule.id = Uuid::new_v4();
        rule
    }

    #[test]
    fn update_if_due_checks_more_often_near_a_cap() {
        let engine = Arc::new(RuleEngine::new());
        engine.add_rule(quota_rule("steam", 1000)).unwrap();
        let traffic = FakeTraffic::new();
        let now = Arc::new(AtomicI64::new(0));
        let clock = Arc::new(Mutex::new(local(2025, 1, 6, 10)));
        let (tracker, _clock) = make_tracker(engine.clone(), traffic.clone(), now.clone(), clock);
        assert!(tracker.update_if_due());
        // Block quota with traffic left: due again after one second.
        now.store(500, Ordering::SeqCst);
        assert!(!tracker.update_if_due());
        now.store(1000, Ordering::SeqCst);
        assert!(tracker.update_if_due());
        // Once used up, checks drop back to every 30 seconds.
        traffic.set(vec![process("steam", 2000, 0)]);
        now.store(2000, Ordering::SeqCst);
        assert!(tracker.update_if_due());
        now.store(10_000, Ordering::SeqCst);
        assert!(!tracker.update_if_due());
        now.store(32_000, Ordering::SeqCst);
        assert!(tracker.update_if_due());
    }

    #[test]
    fn network_scoped_quota_ignores_traffic_off_its_network() {
        let engine = Arc::new(RuleEngine::new());
        let mut rule = quota_rule("steam", 1000);
        rule.metered_only = true;
        let rule = engine.add_rule(rule).unwrap();
        let traffic = FakeTraffic::new();
        let now = Arc::new(AtomicI64::new(0));
        let clock = Arc::new(Mutex::new(local(2025, 1, 6, 10)));
        let (tracker, _clock) = make_tracker(engine.clone(), traffic.clone(), now, clock);

        let metered = onl_core::models::NetworkState { metered: true, network_names: vec![] };
        let unmetered = onl_core::models::NetworkState { metered: false, network_names: vec![] };

        // On the network: traffic counts.
        engine.set_network(Some(metered.clone()));
        traffic.set(vec![process("steam", 5000, 0)]);
        tracker.update();
        assert_eq!(tracker.get_quota_state(rule.id).unwrap().used_bytes, 5000);

        // Off the network: the 400 more raises the baseline instead of counting.
        engine.set_network(Some(unmetered.clone()));
        tracker.update();
        traffic.set(vec![process("steam", 5400, 0)]);
        tracker.update();
        assert_eq!(tracker.get_quota_state(rule.id).unwrap().used_bytes, 5000);

        // Back on the network: another 400 counts again.
        engine.set_network(Some(metered));
        tracker.update();
        traffic.set(vec![process("steam", 5800, 0)]);
        tracker.update();
        assert_eq!(tracker.get_quota_state(rule.id).unwrap().used_bytes, 5400);
    }
}
