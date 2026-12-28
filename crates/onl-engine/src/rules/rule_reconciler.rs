use super::quota_tracker::QuotaTracker;
use super::rule_engine::RuleEngine;
use crate::interception::FlowTracker;
use crate::monitoring::{ProcessFamilies, ProcessProtection, ProtectedProcesses, ServiceHostsSource, TokenCheck};
use crate::rate_limiting::ProcessRateLimiter;
use chrono::Utc;
use onl_core::models::{BandwidthRule, NetworkState, QuotaAction, RuleAction, RuleDirection, TrafficPriority};
use parking_lot::{Mutex, RwLock};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Weak};
use uuid::Uuid;

pub type TokenCheckFn = Arc<dyn Fn(u32) -> TokenCheck + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Policy {
    download: i64,
    upload: i64,
    drop: bool,
    priority: TrafficPriority,
    /// The rule leaves the process out of the whole-PC limit.
    skip_pc_limit: bool,
    /// Key of the budget the processes of one app share a used-up cap's slowdown by
    /// (`None` = this process alone).
    shared_by: Option<String>,
    /// Slowdown from a used-up data cap, kept apart from the app's own rates (0 = none).
    quota_throttle: i64,
}

impl Policy {
    fn blocked() -> Self {
        Self {
            download: 0,
            upload: 0,
            drop: true,
            priority: TrafficPriority::Normal,
            skip_pc_limit: false,
            shared_by: None,
            quota_throttle: 0,
        }
    }

    /// Only a used-up data cap's slowdown applies (no rate rule for the process).
    fn throttle_only(bytes_per_second: i64, shared_by: Option<String>) -> Self {
        Self {
            download: 0,
            upload: 0,
            drop: false,
            priority: TrafficPriority::Normal,
            skip_pc_limit: false,
            shared_by,
            quota_throttle: bytes_per_second.max(0),
        }
    }
}

struct ReconcilerInner {
    /// An active rule names a service, as of the last reconcile.
    service_ruled: bool,
    /// The process each limit set here was meant for.
    applied: HashMap<u32, (String, Option<String>)>,
    /// Active rules whose quota is used up and blocks or throttles, as of the last reconcile.
    used_up_quotas: Vec<BandwidthRule>,
    /// The active rules at the last reconcile, and whether each one's quota was used up.
    inputs: HashSet<(Uuid, bool)>,
}

/// Applies the matching rules to processes' rate limits: on rule changes, when a process opens
/// a flow, and on a timer for schedule/network/quota transitions.
pub struct RuleReconciler {
    rule_engine: Arc<RuleEngine>,
    rate_limiter: ProcessRateLimiter,
    flow_tracker: Arc<FlowTracker>,
    quota_tracker: Option<Arc<QuotaTracker>>,
    service_hosts: Option<Arc<dyn ServiceHostsSource>>,
    token_check: Option<TokenCheckFn>,
    inner: Mutex<ReconcilerInner>,
    families: RwLock<Option<Arc<ProcessFamilies>>>,
}

impl RuleReconciler {
    pub fn new(
        rule_engine: Arc<RuleEngine>,
        rate_limiter: ProcessRateLimiter,
        flow_tracker: Arc<FlowTracker>,
        quota_tracker: Option<Arc<QuotaTracker>>,
        service_hosts: Option<Arc<dyn ServiceHostsSource>>,
        token_check: Option<TokenCheckFn>,
    ) -> Arc<Self> {
        let reconciler = Arc::new(Self {
            rule_engine,
            rate_limiter,
            flow_tracker: flow_tracker.clone(),
            quota_tracker,
            service_hosts,
            token_check,
            inner: Mutex::new(ReconcilerInner {
                service_ruled: false,
                applied: HashMap::new(),
                used_up_quotas: Vec::new(),
                inputs: HashSet::new(),
            }),
            families: RwLock::new(None),
        });
        let weak: Weak<RuleReconciler> = Arc::downgrade(&reconciler);
        flow_tracker.on_flow_registered(Arc::new(move |process_id, process_name, process_path| {
            if let Some(this) = weak.upgrade() {
                this.ensure_limit(process_id, process_name, process_path);
            }
        }));
        reconciler
    }

    /// Gives the reconciler the process families, so a rule that includes the programs its
    /// program starts covers and limits them too.
    pub fn set_families(&self, families: Arc<ProcessFamilies>) {
        *self.families.write() = Some(families);
    }

    fn head_of(&self, process_id: u32) -> Option<onl_core::models::FamilyHead> {
        self.families.read().as_ref().and_then(|f| f.head_of(process_id))
    }

    pub fn reconcile(&self) {
        let mut inner = self.inner.lock();
        let rules = self.rule_engine.get_all_rules();
        let network = self.rule_engine.network();
        let active_profile = self.rule_engine.active_profile();
        let now = Utc::now();
        let used_up = self.used_up_quotas(&rules, network.as_ref(), &active_profile);
        inner.inputs = inputs(&rules, &used_up, network.as_ref(), now, &active_profile);
        inner.service_ruled = rules
            .iter()
            .any(|r| r.service_name.is_some() && r.is_active_for(now, network.as_ref(), &active_profile));
        inner.used_up_quotas = used_up;

        let connections = self.flow_tracker.get_active_connections();
        let mut connected = HashSet::new();
        let mut processes_with_limits = HashSet::new();

        for conn in &connections {
            connected.insert(conn.process_id);
            if let Some(policy) = self.policy_for(
                conn.process_id,
                &conn.process_name,
                conn.process_path.as_deref(),
                &inner.used_up_quotas,
            ) {
                Self::apply(&self.rate_limiter, &mut inner, conn.process_id, &conn.process_name, conn.process_path.as_deref(), policy);
                processes_with_limits.insert(conn.process_id);
            }
        }

        for process_id in &connected {
            if !processes_with_limits.contains(process_id) && self.rate_limiter.has_limit(*process_id) {
                self.rate_limiter.remove_limit(*process_id);
                inner.applied.remove(process_id);
            }
        }

        let applied_snapshot: Vec<(u32, (String, Option<String>))> =
            inner.applied.iter().map(|(pid, p)| (*pid, p.clone())).collect();
        for (process_id, (name, path)) in applied_snapshot {
            if connected.contains(&process_id) {
                continue;
            }
            if let Some(policy) = self.policy_for(process_id, &name, path.as_deref(), &inner.used_up_quotas) {
                Self::enforce(&self.rate_limiter, process_id, &policy);
            } else {
                self.rate_limiter.remove_limit(process_id);
                inner.applied.remove(&process_id);
            }
        }
        drop(inner);
        self.update_fast_refresh();
    }

    /// Runs after a rule is added, edited or removed. Quota state is brought up to date first,
    /// so a used-up quota that was pointed at another app or given a higher limit stops blocking
    /// with the edit instead of at the next quota update.
    pub fn reconcile_after_rule_change(&self) {
        if let Some(quota_tracker) = &self.quota_tracker {
            quota_tracker.update();
        }
        self.reconcile();
    }

    /// Reconciles when a rule's schedule, active dates or network switched it on or off, or a
    /// quota ran out or was reset, since the last pass. Returns true when it reconciled.
    pub fn reconcile_if_changed(&self) -> bool {
        let changed = {
            let inner = self.inner.lock();
            let rules = self.rule_engine.get_all_rules();
            let network = self.rule_engine.network();
            let active_profile = self.rule_engine.active_profile();
            let used_up = self.used_up_quotas(&rules, network.as_ref(), &active_profile);
            inputs(&rules, &used_up, network.as_ref(), Utc::now(), &active_profile) != inner.inputs
        };
        if changed {
            self.reconcile();
        }
        changed
    }

    /// Applies the matching rule's limit when a process that has none opens a flow.
    pub fn ensure_limit(&self, process_id: u32, process_name: &str, process_path: Option<&str>) {
        {
            let mut inner = self.inner.lock();
            if self.rate_limiter.has_limit(process_id) {
                match inner.applied.get(&process_id) {
                    Some(holder) if is_same_process(holder, process_name, process_path) => return,
                    None => return,
                    Some(_) => {
                        self.rate_limiter.remove_limit(process_id);
                        inner.applied.remove(&process_id);
                    }
                }
            }
            let used_up = inner.used_up_quotas.clone();
            if let Some(policy) = self.policy_for(process_id, process_name, process_path, &used_up) {
                Self::apply(&self.rate_limiter, &mut inner, process_id, process_name, process_path, policy);
            }
        }
        self.update_fast_refresh();
    }

    fn update_fast_refresh(&self) {
        let Some(service_hosts) = &self.service_hosts else {
            return;
        };
        let inner = self.inner.lock();
        // Windows' own svchost only: someone's program named svchost.exe elsewhere runs no services.
        let mut fast_refresh = inner.service_ruled;
        if !fast_refresh {
            fast_refresh = inner
                .applied
                .values()
                .any(|(name, path)| BandwidthRule::is_service_host(name, path.as_deref()));
        }
        drop(inner);
        service_hosts.set_fast_refresh(fast_refresh);
    }

    fn apply(
        rate_limiter: &ProcessRateLimiter,
        inner: &mut ReconcilerInner,
        process_id: u32,
        process_name: &str,
        process_path: Option<&str>,
        policy: Policy,
    ) {
        Self::enforce(rate_limiter, process_id, &policy);
        inner
            .applied
            .insert(process_id, (process_name.to_string(), process_path.map(str::to_string)));
    }

    fn enforce(rate_limiter: &ProcessRateLimiter, process_id: u32, policy: &Policy) {
        if policy.drop {
            rate_limiter.block(process_id);
            return;
        }
        // The process's own rates; processes of one app share them through the app key the packet
        // path sets (`set_app`, keyed by the program or the family head). Host programs, services
        // and rules that limit each process get no app key there, so each has its limit to itself.
        rate_limiter.set_limit(process_id, policy.download, policy.upload);
        rate_limiter.set_priority(process_id, policy.priority);
        rate_limiter.set_skips_pc_limit(process_id, policy.skip_pc_limit);
        // A used-up data cap's slowdown is charged on top of the app's own rates, in its own
        // shared budget, so raising the cap or a new period lifts it without touching them.
        rate_limiter.set_quota_throttle_shared(
            process_id,
            policy.quota_throttle,
            policy.shared_by.as_deref(),
        );
    }

    /// What the process gets: a used-up quota that blocks wins, then the tighter of its limit
    /// rule and any used-up quota that throttles. Windows' own processes get nothing.
    fn policy_for(
        &self,
        process_id: u32,
        process_name: &str,
        process_path: Option<&str>,
        used_up_quotas: &[BandwidthRule],
    ) -> Option<Policy> {
        let services = self
            .service_hosts
            .as_ref()
            .and_then(|hosts| hosts.resolve(process_id, process_name));
        let token_check = if ProtectedProcesses::may_be_protected(process_name) {
            self.token_check
                .as_ref()
                .map(|check| check(process_id))
                .unwrap_or(TokenCheck::NotChecked)
        } else {
            TokenCheck::NotChecked
        };
        if ProtectedProcesses::of(process_name, services.as_deref(), process_path, token_check)
            != ProcessProtection::None
        {
            return None;
        }
        let head = self.head_of(process_id);
        let mut policy = self.rule_limit_for(process_id, process_name, process_path, services.as_deref(), head.as_ref());
        // A child program that follows its parent's rule shares the parent's app budget.
        let app_key = head
            .as_ref()
            .map(|h| h.name.to_ascii_lowercase())
            .unwrap_or_else(|| process_name.to_ascii_lowercase());
        let mut quota_throttle = 0_i64;
        for rule in used_up_quotas {
            if !rule.covers(process_name, process_path, services.as_deref(), head.as_ref()) {
                continue;
            }
            let Some(quota) = &rule.quota else { continue };
            if quota.on_exceeded == QuotaAction::Block {
                return Some(Policy::blocked());
            }
            if quota.throttle_bytes_per_second > 0 {
                quota_throttle = if quota_throttle > 0 {
                    quota_throttle.min(quota.throttle_bytes_per_second)
                } else {
                    quota.throttle_bytes_per_second
                };
            }
        }
        if quota_throttle > 0 {
            match &mut policy {
                Some(current) => current.quota_throttle = quota_throttle,
                None => policy = Some(Policy::throttle_only(quota_throttle, Some(app_key))),
            }
        }
        policy
    }

    fn rule_limit_for(
        &self,
        process_id: u32,
        process_name: &str,
        process_path: Option<&str>,
        services: Option<&[String]>,
        head: Option<&onl_core::models::FamilyHead>,
    ) -> Option<Policy> {
        let _ = process_id;
        let network = self.rule_engine.network();
        let active_profile = self.rule_engine.active_profile();
        let rule = self
            .rule_engine
            .find_process_wide_rule_for(process_name, process_path, services, head)?;
        if rule.action == RuleAction::Block
            || !rule.is_active_for(Utc::now(), network.as_ref(), &active_profile)
        {
            return None;
        }
        // An Allow rule sets no rates, only how the app shares the whole-PC limit. A rule that
        // limits each connection has no process-wide rate either; the packet path charges each
        // connection's own bucket from the rule, so leaving the process rate at zero keeps it
        // from also sharing one app-wide bucket.
        let limits = rule.action == RuleAction::Limit && !rule.limit_each_connection;
        let download = if limits && matches!(rule.direction, RuleDirection::Both | RuleDirection::Download) {
            rule.download_bytes_per_second
        } else {
            0
        };
        let upload = if limits && matches!(rule.direction, RuleDirection::Both | RuleDirection::Upload) {
            rule.upload_bytes_per_second
        } else {
            0
        };
        let each_process = rule.limit_each_process
            || crate::rules::rule_engine::is_host_program(process_name, process_path);
        // Processes of one app share a quota slowdown keyed by the app's name (a child program
        // shares its parent's), except where each process gets its own.
        let shared_by = (!each_process).then(|| {
            head.map(|h| h.name.to_ascii_lowercase())
                .unwrap_or_else(|| process_name.to_ascii_lowercase())
        });
        if download > 0
            || upload > 0
            || rule.traffic_priority != TrafficPriority::Normal
            || rule.skip_pc_limit
        {
            Some(Policy {
                download,
                upload,
                drop: false,
                priority: rule.traffic_priority,
                skip_pc_limit: rule.skip_pc_limit,
                shared_by,
                quota_throttle: 0,
            })
        } else {
            None
        }
    }

    fn used_up_quotas(
        &self,
        rules: &[BandwidthRule],
        network: Option<&NetworkState>,
        active_profile: &str,
    ) -> Vec<BandwidthRule> {
        let Some(quota_tracker) = &self.quota_tracker else {
            return Vec::new();
        };
        // A state only counts for the apps it was measured on.
        let used_up: HashMap<Uuid, _> = quota_tracker
            .get_all_quota_states()
            .into_iter()
            .filter(|s| s.is_exceeded)
            .map(|s| (s.rule_id, s))
            .collect();
        let now = Utc::now();
        rules
            .iter()
            .filter(|r| {
                let Some(quota) = &r.quota else { return false };
                used_up.get(&r.id).is_some_and(|state| state.is_for(r))
                    && matches!(quota.on_exceeded, QuotaAction::Block | QuotaAction::Throttle)
                    && r.is_active_for(now, network, active_profile)
            })
            .cloned()
            .collect()
    }
}

fn inputs(
    rules: &[BandwidthRule],
    used_up_quotas: &[BandwidthRule],
    network: Option<&NetworkState>,
    now: chrono::DateTime<Utc>,
    active_profile: &str,
) -> HashSet<(Uuid, bool)> {
    let used_up: HashSet<Uuid> = used_up_quotas.iter().map(|r| r.id).collect();
    rules
        .iter()
        .filter(|r| r.is_active_for(now, network, active_profile))
        .map(|r| (r.id, used_up.contains(&r.id)))
        .collect()
}

// (Quota throttles are carried in `Policy::quota_throttle` and applied as a separate shared
// budget by `enforce`, so they no longer fold into an app's own rates.)

fn is_same_process(holder: &(String, Option<String>), process_name: &str, process_path: Option<&str>) -> bool {
    holder.0.eq_ignore_ascii_case(process_name)
        && (holder.1.is_none()
            || process_path.is_none()
            || holder
                .1
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(process_path.unwrap_or(""))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitoring::TrafficUsageSource;
    use onl_core::models::{FlowKey, ProcessTrafficInfo, QuotaConfig, QuotaPeriod, TransportProtocol};
    use parking_lot::Mutex as PMutex;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    struct FakeTraffic {
        totals: PMutex<Vec<ProcessTrafficInfo>>,
    }

    impl TrafficUsageSource for FakeTraffic {
        fn get_all_processes(&self) -> Vec<ProcessTrafficInfo> {
            self.totals.lock().clone()
        }
    }

    struct FakeServiceHosts {
        map: PMutex<HashMap<u32, Vec<String>>>,
    }

    impl ServiceHostsSource for FakeServiceHosts {
        fn services_in(&self, process_id: u32) -> Option<Vec<String>> {
            self.map.lock().get(&process_id).cloned()
        }

        fn resolve(&self, process_id: u32, _process_name: &str) -> Option<Vec<String>> {
            self.map.lock().get(&process_id).cloned()
        }

        fn refresh(&self) {}
    }

    fn flow(local_port: u16) -> FlowKey {
        FlowKey {
            protocol: TransportProtocol::Tcp,
            local_address: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)),
            local_port,
            remote_address: IpAddr::V4(Ipv4Addr::new(93, 184, 215, 14)),
            remote_port: 443,
        }
    }

    fn limit_rule(name: &str, down: i64, up: i64) -> BandwidthRule {
        let mut r = BandwidthRule::default();
        r.name = name.to_string();
        r.process_name = Some(name.to_string());
        r.action = RuleAction::Limit;
        r.direction = RuleDirection::Both;
        r.download_bytes_per_second = down;
        r.upload_bytes_per_second = up;
        r
    }

    struct Harness {
        engine: Arc<RuleEngine>,
        limiter: ProcessRateLimiter,
        flows: Arc<FlowTracker>,
        reconciler: Arc<RuleReconciler>,
        traffic: Arc<FakeTraffic>,
        quota: Arc<QuotaTracker>,
    }

    fn harness_with(service_hosts: Option<Arc<dyn ServiceHostsSource>>) -> Harness {
        let engine = Arc::new(RuleEngine::new());
        let limiter = ProcessRateLimiter::new();
        let flows = Arc::new(FlowTracker::new());
        let traffic = Arc::new(FakeTraffic { totals: PMutex::new(Vec::new()) });
        let quota = Arc::new(QuotaTracker::new(engine.clone(), traffic.clone()));
        let reconciler = RuleReconciler::new(
            engine.clone(),
            limiter.clone(),
            flows.clone(),
            Some(quota.clone()),
            service_hosts,
            None,
        );
        Harness { engine, limiter, flows, reconciler, traffic, quota }
    }

    fn harness() -> Harness {
        harness_with(None)
    }

    #[test]
    fn limit_rule_applies_to_new_flow_immediately() {
        let h = harness();
        let rule = h.engine.add_rule(limit_rule("steam", 100_000, 50_000)).unwrap();
        h.reconciler.reconcile_after_rule_change();
        h.flows.register_flow(flow(50000), 100, "steam", Some(r"C:\steam.exe"), None, None);
        assert_eq!(h.limiter.try_get_limit(100), Some((100_000, 50_000)));
        assert!(h.limiter.has_limit(100));

        // Removing the rule drops the limit even when the app has no open connections.
        h.flows.unregister_flow(flow(50000));
        h.flows.forget_process(100, None, None);
        h.engine.remove_rule(rule.id);
        h.reconciler.reconcile_after_rule_change();
        assert!(!h.limiter.has_limit(100));
    }

    #[test]
    fn block_rule_is_enforced_per_packet_not_as_a_rate_limiter_block() {
        // A Block rule is matched in the packet loop; the reconciler only manages rate limits
        // and quota blocks. So a Block rule must not leave a limiter entry behind.
        let h = harness();
        let mut rule = limit_rule("steam", 0, 0);
        rule.action = RuleAction::Block;
        h.engine.add_rule(rule).unwrap();
        h.reconciler.reconcile_after_rule_change();
        h.flows.register_flow(flow(50000), 100, "steam", None, None, None);
        assert!(!h.limiter.has_limit(100));
        assert!(h.engine.find_matching_rule("steam", None, None).unwrap().action == RuleAction::Block);
    }

    #[test]
    fn protected_windows_processes_get_no_limit() {
        let h = harness();
        h.engine.add_rule(limit_rule("lsass", 1000, 0)).unwrap();
        h.reconciler.reconcile();
        h.flows.register_flow(flow(50000), 300, "lsass", Some(r"C:\Windows\System32\lsass.exe"), None, None);
        assert!(!h.limiter.has_limit(300));
        // A copy outside System32 is just an app.
        h.flows.register_flow(flow(50001), 301, "lsass", Some(r"C:\Temp\lsass.exe"), None, None);
        assert!(h.limiter.has_limit(301));
        // svchost without a known service list is protected.
        h.engine.add_rule(limit_rule("svchost", 1000, 0)).ok();
        h.flows.register_flow(flow(50002), 302, "svchost", Some(r"C:\Windows\System32\svchost.exe"), None, None);
        assert!(!h.limiter.has_limit(302));
    }

    #[test]
    fn service_rules_use_service_hosts() {
        let hosts = Arc::new(FakeServiceHosts { map: Mutex::new(HashMap::new()) });
        hosts.map.lock().insert(400, vec!["BITS".to_string()]);
        hosts.map.lock().insert(401, vec!["Dnscache".to_string()]);
        let h = harness_with(Some(hosts));
        let mut rule = BandwidthRule::default();
        rule.name = "BITS".into();
        rule.service_name = Some("BITS".into());
        rule.action = RuleAction::Limit;
        rule.direction = RuleDirection::Both;
        rule.download_bytes_per_second = 1234;
        h.engine.add_rule(rule).unwrap();
        h.reconciler.reconcile_after_rule_change();
        h.flows.register_flow(flow(1), 400, "svchost", Some(r"C:\Windows\System32\svchost.exe"), None, None);
        assert_eq!(h.limiter.try_get_limit(400), Some((1234, 0)));
        // The svchost carrying DNS is protected, even if a BITS rule matched it.
        h.flows.register_flow(flow(2), 401, "svchost", Some(r"C:\Windows\System32\svchost.exe"), None, None);
        assert!(!h.limiter.has_limit(401));
    }

    #[test]
    fn allow_rule_sets_priority_only() {
        let h = harness();
        let mut rule = limit_rule("zoom", 0, 0);
        rule.action = RuleAction::Allow;
        rule.traffic_priority = TrafficPriority::High;
        h.engine.add_rule(rule).unwrap();
        h.reconciler.reconcile_after_rule_change();
        h.flows.register_flow(flow(1), 500, "zoom", None, None, None);
        assert!(h.limiter.has_limit(500));
        assert!(!h.limiter.has_rate_limit(500));
        assert_eq!(h.limiter.priority_of(500), TrafficPriority::High);
    }

    #[test]
    fn used_up_quota_blocks_and_throttles() {
        let h = harness();
        let mut rule = limit_rule("steam", 500_000, 0);
        rule.quota = Some(QuotaConfig {
            limit_bytes: 1000,
            period: QuotaPeriod::Daily,
            reset_day: 1,
            on_exceeded: QuotaAction::Block,
            throttle_bytes_per_second: 0,
            warning_percent: 80,
        });
        let rule = h.engine.add_rule(rule).unwrap();
        h.flows.register_flow(flow(1), 600, "steam", None, None, None);
        *h.traffic.totals.lock() = vec![ProcessTrafficInfo {
            process_id: 600,
            process_name: "steam".into(),
            total_bytes_received: 1500,
            ..Default::default()
        }];
        h.quota.update();
        h.reconciler.reconcile();
        assert!(h.limiter.is_blocked(600));

        // Raising the quota and setting it to throttle: tighter of rule limit and throttle.
        let mut throttled = rule.clone();
        throttled.quota.as_mut().unwrap().limit_bytes = 10_000;
        throttled.quota.as_mut().unwrap().on_exceeded = QuotaAction::Throttle;
        throttled.quota.as_mut().unwrap().throttle_bytes_per_second = 20_000;
        h.engine.update_rule(throttled).unwrap();
        *h.traffic.totals.lock() = vec![ProcessTrafficInfo {
            process_id: 600,
            process_name: "steam".into(),
            total_bytes_received: 15_000,
            ..Default::default()
        }];
        h.reconciler.reconcile_after_rule_change();
        assert!(!h.limiter.is_blocked(600));
        assert_eq!(h.limiter.try_get_limit(600), Some((20_000, 20_000)));
        assert!(h.limiter.try_reserve(600, 10, false, Duration::from_secs(1)).is_some());
    }

    #[test]
    fn include_children_rule_limits_the_programs_its_program_started() {
        use crate::monitoring::running_processes::RunningProcess;
        use crate::monitoring::{HeldState, ProcessFamilies};
        let h = harness();
        let mut rule = limit_rule("launcher", 5000, 0);
        rule.include_children = true;
        h.engine.add_rule(rule).unwrap();
        let families = ProcessFamilies::new(
            h.engine.clone(),
            || {
                Ok(vec![
                    RunningProcess { process_id: 800, parent_id: 1, started_at: 100, name: "launcher".into() },
                    RunningProcess { process_id: 801, parent_id: 800, started_at: 120, name: "helper".into() },
                ])
            },
            |_| None,
            |_, _| Some(HeldState::Unheld),
        );
        families.refresh_at(1000);
        h.reconciler.set_families(families);
        h.reconciler.reconcile_after_rule_change();
        h.flows.register_flow(flow(50000), 801, "helper", Some(r"C:\Temp\helper.exe"), None, None);
        assert_eq!(h.limiter.try_get_limit(801), Some((5000, 0)));
    }

    #[test]
    fn reconcile_if_changed_detects_network_rule_switching() {
        let h = harness();
        let mut rule = limit_rule("steam", 5000, 0);
        rule.metered_only = true;
        h.engine.add_rule(rule).unwrap();
        h.engine.set_network(Some(NetworkState { metered_by_user: None, metered: false, network_names: vec![] }));
        h.reconciler.reconcile();
        assert!(!h.reconciler.reconcile_if_changed());
        h.flows.register_flow(flow(1), 700, "steam", None, None, None);
        assert!(!h.limiter.has_limit(700));
        h.engine.set_network(Some(NetworkState { metered_by_user: None, metered: true, network_names: vec![] }));
        assert!(h.reconciler.reconcile_if_changed());
        assert_eq!(h.limiter.try_get_limit(700), Some((5000, 0)));
        h.engine.set_network(Some(NetworkState { metered_by_user: None, metered: false, network_names: vec![] }));
        assert!(h.reconciler.reconcile_if_changed());
        assert!(!h.limiter.has_limit(700));
    }
}
