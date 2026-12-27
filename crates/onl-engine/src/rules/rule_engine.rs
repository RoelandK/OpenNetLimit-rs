use super::quota_tracker;
use super::traffic_scope;
use crate::monitoring::ProtectedProcesses;
use arc_swap::{ArcSwap, ArcSwapOption};
use chrono::{DateTime, Utc};
use onl_core::models::{BandwidthRule, FamilyHead, NetworkState, PublisherResolver, TrafficScope};
use parking_lot::{Mutex, RwLock};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError(pub String);

impl std::fmt::Display for RuleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RuleError {}

impl From<serde_json::Error> for RuleError {
    fn from(e: serde_json::Error) -> Self {
        RuleError(format!("invalid JSON: {e}"))
    }
}

impl From<std::io::Error> for RuleError {
    fn from(e: std::io::Error) -> Self {
        RuleError(e.to_string())
    }
}

#[derive(Clone)]
struct RemovedEntry {
    place: i64,
    removed_at_counter: i64,
    rule: BandwidthRule,
    removed_utc: DateTime<Utc>,
}

struct Inner {
    rules: Vec<BandwidthRule>,
    /// Each rule's place among rules of equal priority, lowest first: the order they were added
    /// or loaded in. The first rule that matches wins.
    order: HashMap<Uuid, i64>,
    /// Rules removed lately (the Rules tab's undo, or importing an export).
    removed_order: HashMap<Uuid, RemovedEntry>,
    next_order: i64,
    removals: i64,
    /// How many times a change left each rule's quota not counting.
    quota_stops: HashMap<Uuid, i64>,
}

const MAX_REMEMBERED: usize = 64;
const MAX_QUOTA_STOPS: usize = 4096;
/// How long a rule removed before the service stopped can still be put back with its id after
/// it starts again.
pub const REMOVED_KEPT_ACROSS_RESTART_MINUTES: i64 = 10;

type ChangeHandler = Arc<dyn Fn() + Send + Sync>;

/// How many connections a rule decided about, and when the newest of them came up.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleMatches {
    #[serde(default)]
    pub rule_id: Uuid,
    #[serde(default)]
    pub connections: i64,
    #[serde(default = "Utc::now")]
    pub last_utc: DateTime<Utc>,
}

/// Programs that do nothing of their own: each process runs whatever app or script it was started
/// for, so their processes don't share a limit. File names without ".exe".
const HOST_PROGRAMS: &[&str] = &[
    "dotnet",
    "java",
    "javaw",
    "msedgewebview2",
    "node",
    "powershell",
    "pwsh",
    "python",
    "pythonw",
];

/// Whether the process is one of the programs that only run other apps (Java, Python, Node.js,
/// .NET, PowerShell, WebView2), whose processes never share a limit.
pub fn is_host_program(process_name: &str, process_path: Option<&str>) -> bool {
    let source = match process_path {
        Some(path) if !path.trim().is_empty() => {
            onl_core::windows_folders::file_name(path).unwrap_or_default()
        }
        _ => process_name.to_string(),
    };
    let Some(name) = onl_core::normalize_process_name(Some(&source)) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    if HOST_PROGRAMS.contains(&lower.as_str()) {
        return true;
    }
    // Python from the Microsoft Store runs as python3.12, and python.org's free-threaded build
    // as python3.14t.
    let versioned = lower
        .strip_prefix("python")
        .or_else(|| lower.strip_prefix("pythonw"));
    versioned.is_some_and(|rest| {
        let rest = rest.strip_suffix('t').unwrap_or(rest);
        !rest.is_empty()
            && rest
                .split('.')
                .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
    })
}

/// Whether a program's signature is still to be checked, so its publisher isn't known either way.
pub type PublisherUncheckedFn = Arc<dyn Fn(&str) -> bool + Send + Sync>;

pub struct RuleEngine {
    inner: RwLock<Inner>,
    snapshot: ArcSwap<Vec<BandwidthRule>>,
    network: ArcSwapOption<NetworkState>,
    active_profile: ArcSwap<String>,
    /// Optional cached Authenticode signer lookup used when a rule specifies
    /// [`BandwidthRule::publisher_filter`].
    publisher_resolver: RwLock<Option<PublisherResolver>>,
    /// Whether a program's signature is still to be checked.
    publisher_unchecked: RwLock<Option<PublisherUncheckedFn>>,
    utc_now: Box<dyn Fn() -> DateTime<Utc> + Send + Sync>,
    rules_changed: Mutex<Vec<ChangeHandler>>,
    matches: Mutex<HashMap<Uuid, RuleMatches>>,
    unnamed: Mutex<HashMap<Uuid, i64>>,
}

impl Default for RuleEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl RuleEngine {
    pub fn new() -> Self {
        Self::with_clock(Box::new(Utc::now))
    }

    /// The clock rule removals are stamped with. Tests set it.
    pub fn with_clock(utc_now: Box<dyn Fn() -> DateTime<Utc> + Send + Sync>) -> Self {
        Self {
            inner: RwLock::new(Inner {
                rules: Vec::new(),
                order: HashMap::new(),
                removed_order: HashMap::new(),
                next_order: 0,
                removals: 0,
                quota_stops: HashMap::new(),
            }),
            snapshot: ArcSwap::from_pointee(Vec::new()),
            network: ArcSwapOption::empty(),
            active_profile: ArcSwap::from_pointee("Default".to_string()),
            publisher_resolver: RwLock::new(None),
            publisher_unchecked: RwLock::new(None),
            utc_now,
            rules_changed: Mutex::new(Vec::new()),
            matches: Mutex::new(HashMap::new()),
            unnamed: Mutex::new(HashMap::new()),
        }
    }

    pub fn set_publisher_resolver(&self, resolver: Option<PublisherResolver>) {
        *self.publisher_resolver.write() = resolver;
    }

    pub fn publisher_resolver(&self) -> Option<PublisherResolver> {
        self.publisher_resolver.read().clone()
    }

    pub fn set_publisher_unchecked(&self, unchecked: Option<PublisherUncheckedFn>) {
        *self.publisher_unchecked.write() = unchecked;
    }

    fn rule_matches_process(
        &self,
        rule: &BandwidthRule,
        process_name: &str,
        process_path: Option<&str>,
        services: Option<&[String]>,
        resolver: Option<&PublisherResolver>,
    ) -> bool {
        rule.matches_process_services_with_resolver(process_name, process_path, services, resolver)
    }

    fn rule_covers(
        &self,
        rule: &BandwidthRule,
        process_name: &str,
        process_path: Option<&str>,
        services: Option<&[String]>,
        head: Option<&FamilyHead>,
        resolver: Option<&PublisherResolver>,
    ) -> bool {
        rule.covers_with_resolver(process_name, process_path, services, head, resolver)
    }

    /// Counts a connection for the rule that decides it. Once a connection, never once a packet.
    pub fn count_match(&self, rule_id: Uuid) {
        let now = (self.utc_now)();
        let mut matches = self.matches.lock();
        let entry = matches.entry(rule_id).or_insert_with(|| RuleMatches {
            rule_id,
            connections: 0,
            last_utc: now,
        });
        entry.connections = entry.connections.saturating_add(1);
        entry.last_utc = now;
    }

    /// What the rule matched so far, or None when no connection has fallen under it yet.
    pub fn matches_of(&self, rule_id: Uuid) -> Option<RuleMatches> {
        self.matches.lock().get(&rule_id).cloned()
    }

    /// What the rules in the list matched, to be kept across a restart.
    pub fn save_matches(&self) -> Vec<RuleMatches> {
        let rules = self.snapshot.load();
        let matches = self.matches.lock();
        rules
            .iter()
            .filter_map(|rule| matches.get(&rule.id).cloned())
            .collect()
    }

    /// Puts back what `save_matches` gave before a restart.
    pub fn restore_matches(&self, saved: &[RuleMatches]) {
        let mut matches = self.matches.lock();
        for entry in saved {
            if entry.connections > 0 && !entry.rule_id.is_nil() {
                matches.insert(entry.rule_id, entry.clone());
            }
        }
    }

    /// Counts a connection nobody saw a name for, under every active domain rule in force that it
    /// fits apart from the name. An app that looks names up itself over HTTPS leaves nothing to
    /// match.
    #[allow(clippy::too_many_arguments)]
    pub fn count_unnamed(
        &self,
        process_name: &str,
        process_path: Option<&str>,
        remote_address: Option<&IpAddr>,
        remote_port: Option<i32>,
        protocol: Option<&str>,
        country_code: Option<&str>,
        services: Option<&[String]>,
        past_a_link: bool,
    ) {
        let rules = self.snapshot.load();
        let network = self.network_arc();
        let active_profile = self.active_profile();
        let now = (self.utc_now)();
        let scope = remote_address.map(|address| traffic_scope::scope_of(*address, false, past_a_link));
        let resolver = self.publisher_resolver();
        let mut unnamed = self.unnamed.lock();
        for rule in rules.iter() {
            if rule.dns_domain_filter.is_some()
                && rule.is_active_for(now, network.as_deref(), &active_profile)
                && self.rule_matches_process(rule, process_name, process_path, services, resolver.as_ref())
                && rule.matches_connection_in_scope(remote_address, remote_port, protocol, scope)
                && rule.matches_country(country_code)
            {
                let entry = unnamed.entry(rule.id).or_insert(0);
                *entry = entry.saturating_add(1);
            }
        }
    }

    /// How many connections a domain rule couldn't go by since the engine started, for want of a name.
    pub fn unnamed_of(&self, rule_id: Uuid) -> i64 {
        self.unnamed.lock().get(&rule_id).copied().unwrap_or(0)
    }

    pub fn subscribe_rules_changed(&self, handler: ChangeHandler) {
        self.rules_changed.lock().push(handler);
    }

    fn notify_rules_changed(&self) {
        let handlers: Vec<ChangeHandler> = self.rules_changed.lock().clone();
        for handler in handlers {
            handler();
        }
    }

    /// The network the PC is on as the service last read it. Setting it changes no rule, so it
    /// saves nothing and raises nothing: the service reconciles after.
    pub fn network(&self) -> Option<NetworkState> {
        self.network.load_full().map(|n| (*n).clone())
    }

    pub fn set_network(&self, network: Option<NetworkState>) {
        match network {
            Some(network) => self.network.store(Some(Arc::new(network))),
            None => self.network.store(None),
        }
    }

    fn network_arc(&self) -> Option<Arc<NetworkState>> {
        self.network.load_full()
    }

    /// Name of the active rule profile. Read once per lookup on the hot packet path.
    pub fn active_profile(&self) -> String {
        (**self.active_profile.load()).clone()
    }

    pub fn set_active_profile(&self, value: &str) {
        let normalized = if value.trim().is_empty() {
            "Default".to_string()
        } else {
            value.trim().to_string()
        };
        self.active_profile.store(Arc::new(normalized));
    }

    pub fn add_rule(&self, mut rule: BandwidthRule) -> Result<BandwidthRule, RuleError> {
        rule.normalize_note();
        {
            let mut inner = self.inner.write();
            // A rule copied from an export keeps its id, so a new rule whose id is taken gets its own.
            let taken = rule.id.is_nil() || inner.rules.iter().any(|r| r.id == rule.id);
            // The Rules tab's undo adds a removed rule back with its id: checked against what it
            // was, so a rule saved before a check existed comes back as it went.
            let existing = if taken {
                None
            } else {
                inner.removed_order.get(&rule.id).map(|r| r.rule.clone())
            };
            validate_rule(&rule, existing.as_ref())?;
            refuse_new_service_host_rule(&rule, existing.as_ref())?;
            if taken {
                rule.id = Uuid::new_v4();
            }
            insert_locked(&mut inner, rule.clone());
            sort_by_priority_locked(&mut inner);
            self.publish_snapshot(&inner);
        }
        self.notify_rules_changed();
        Ok(rule)
    }

    pub fn remove_rule(&self, rule_id: Uuid) {
        let mut removed_any = false;
        {
            let mut inner = self.inner.write();
            if let Some(rule) = inner.rules.iter().find(|r| r.id == rule_id).cloned() {
                if let Some(place) = inner.order.remove(&rule_id) {
                    if inner.removed_order.len() >= MAX_REMEMBERED {
                        if let Some((&oldest, _)) = inner
                            .removed_order
                            .iter()
                            .min_by_key(|(_, entry)| entry.removed_at_counter)
                        {
                            inner.removed_order.remove(&oldest);
                        }
                    }
                    let counter = inner.removals;
                    inner.removals += 1;
                    inner.removed_order.insert(
                        rule_id,
                        RemovedEntry {
                            place,
                            removed_at_counter: counter,
                            rule,
                            removed_utc: (self.utc_now)(),
                        },
                    );
                }
            }
            let before = inner.rules.len();
            inner.rules.retain(|r| r.id != rule_id);
            removed_any = inner.rules.len() != before;
            if removed_any {
                self.publish_snapshot(&inner);
            }
        }
        // A rule that wasn't there (a second window deleting it again) changed nothing to save.
        if removed_any {
            self.notify_rules_changed();
        }
    }

    pub fn update_rule(&self, mut rule: BandwidthRule) -> Result<(), RuleError> {
        rule.normalize_note();
        {
            let mut inner = self.inner.write();
            let index = inner.rules.iter().position(|r| r.id == rule.id);
            // Checked against the rule it replaces, so one saved before a check existed can
            // still be turned off or renamed without first fixing what that check would refuse.
            let existing = match index {
                Some(i) => Some(inner.rules[i].clone()),
                None => inner.removed_order.get(&rule.id).map(|r| r.rule.clone()),
            };
            validate_rule(&rule, existing.as_ref())?;
            refuse_new_service_host_rule(&rule, existing.as_ref())?;
            if let Some(i) = index {
                inner.rules[i] = rule.clone();
                count_quota_stop_locked(&mut inner, &rule);
            } else {
                insert_locked(&mut inner, rule);
            }
            sort_by_priority_locked(&mut inner);
            self.publish_snapshot(&inner);
        }
        self.notify_rules_changed();
        Ok(())
    }

    /// Replaces a rule that's there and returns true, or changes nothing and returns false when
    /// there's none with its id. `update_rule` adds one that's missing, which is right for an
    /// import but brought back a rule someone deleted while another window still showed it.
    pub fn try_update_rule(&self, mut rule: BandwidthRule) -> Result<bool, RuleError> {
        rule.normalize_note();
        {
            let mut inner = self.inner.write();
            let Some(index) = inner.rules.iter().position(|r| r.id == rule.id) else {
                return Ok(false);
            };
            let existing = inner.rules[index].clone();
            validate_rule(&rule, Some(&existing))?;
            refuse_new_service_host_rule(&rule, Some(&existing))?;
            inner.rules[index] = rule.clone();
            count_quota_stop_locked(&mut inner, &rule);
            sort_by_priority_locked(&mut inner);
            self.publish_snapshot(&inner);
        }
        self.notify_rules_changed();
        Ok(true)
    }

    pub fn get_rule(&self, rule_id: Uuid) -> Option<BandwidthRule> {
        self.inner.read().rules.iter().find(|r| r.id == rule_id).cloned()
    }

    pub fn get_all_rules(&self) -> Vec<BandwidthRule> {
        self.inner.read().rules.clone()
    }

    /// The rules, read together with how many times a change left each rule's quota not counting.
    pub fn get_all_rules_with_quota_stops(&self) -> (Vec<BandwidthRule>, HashMap<Uuid, i64>) {
        let inner = self.inner.read();
        (inner.rules.clone(), inner.quota_stops.clone())
    }

    pub fn find_matching_rule(
        &self,
        process_name: &str,
        process_path: Option<&str>,
        services: Option<&[String]>,
    ) -> Option<BandwidthRule> {
        let rules = self.snapshot.load();
        let network = self.network_arc();
        let active_profile = self.active_profile();
        let now = (self.utc_now)();
        let resolver = self.publisher_resolver();
        for rule in rules.iter() {
            if rule.is_active_for(now, network.as_deref(), &active_profile)
                && self.rule_matches_process(rule, process_name, process_path, services, resolver.as_ref())
            {
                return Some(rule.clone());
            }
        }
        None
    }

    /// First active rule covering all of the process's connections (skipping rules scoped to a
    /// port, address, protocol, domain or country), for process-wide rate-limit reconciliation.
    pub fn find_process_wide_rule(
        &self,
        process_name: &str,
        process_path: Option<&str>,
        services: Option<&[String]>,
    ) -> Option<BandwidthRule> {
        let rules = self.snapshot.load();
        let network = self.network_arc();
        let active_profile = self.active_profile();
        let now = (self.utc_now)();
        let resolver = self.publisher_resolver();
        for rule in rules.iter() {
            if !rule.has_connection_filters()
                && rule.is_active_for(now, network.as_deref(), &active_profile)
                && self.rule_matches_process(rule, process_name, process_path, services, resolver.as_ref())
            {
                return Some(rule.clone());
            }
        }
        None
    }

    /// Whether a rule that's turned on names the program, whatever its hours and connections.
    /// Ask mode leaves such a program alone: someone already decided about it.
    pub fn has_rule_for(&self, process_name: &str, process_path: Option<&str>, services: Option<&[String]>) -> bool {
        self.has_rule_for_family(process_name, process_path, services, None)
    }

    /// `has_rule_for`, and whether the program is covered by a rule that includes its children
    /// through `head`.
    pub fn has_rule_for_family(
        &self,
        process_name: &str,
        process_path: Option<&str>,
        services: Option<&[String]>,
        head: Option<&FamilyHead>,
    ) -> bool {
        let rules = self.snapshot.load();
        let active_profile = self.active_profile();
        let now = (self.utc_now)();
        let resolver = self.publisher_resolver();
        rules.iter().any(|rule| {
            rule.enabled
                && !rule.is_expired_at(now)
                && rule.applies_in_profile(Some(&active_profile))
                && (self.rule_matches_process(rule, process_name, process_path, services, resolver.as_ref())
                    || (rule.include_children
                        && self.rule_covers(rule, process_name, process_path, services, head, resolver.as_ref())))
        })
    }

    /// Whether a rule names the program but asks for a publisher, and the program's signature
    /// hasn't been checked yet. The first packet after a start, or after the app updated itself,
    /// comes before that check is done, and no rule matches it until then.
    pub fn awaits_publisher_of(
        &self,
        process_name: &str,
        process_path: Option<&str>,
        services: Option<&[String]>,
    ) -> bool {
        if process_path.is_none_or(|path| path.trim().is_empty()) {
            return false;
        }
        let unchecked = self.publisher_unchecked.read().clone();
        let Some(unchecked) = unchecked else {
            return false;
        };
        if !unchecked(process_path.unwrap_or("")) {
            return false;
        }
        let active_profile = self.active_profile();
        let now = (self.utc_now)();
        let rules = self.snapshot.load();
        rules.iter().any(|rule| {
            rule.enabled
                && rule
                    .publisher_filter
                    .as_deref()
                    .is_some_and(|publisher| !publisher.trim().is_empty())
                && !rule.is_expired_at(now)
                && rule.applies_in_profile(Some(&active_profile))
                && rule.matches_process_services_ignoring_publisher(process_name, process_path, services)
        })
    }

    /// First active rule covering all of the process's connections, following `head` when a rule
    /// includes the programs it starts.
    pub fn find_process_wide_rule_for(
        &self,
        process_name: &str,
        process_path: Option<&str>,
        services: Option<&[String]>,
        head: Option<&FamilyHead>,
    ) -> Option<BandwidthRule> {
        let rules = self.snapshot.load();
        let network = self.network_arc();
        let active_profile = self.active_profile();
        let now = (self.utc_now)();
        let resolver = self.publisher_resolver();
        for rule in rules.iter() {
            if !rule.has_connection_filters()
                && rule.is_active_for(now, network.as_deref(), &active_profile)
                && self.rule_covers(rule, process_name, process_path, services, head, resolver.as_ref())
            {
                return Some(rule.clone());
            }
        }
        None
    }

    /// Whether the rule deciding the whole process gives each process the whole limit. A rule with
    /// a connection filter always has one limit for all it matches, and so do host programs.
    pub fn limits_each_process_for(
        &self,
        process_name: &str,
        process_path: Option<&str>,
        services: Option<&[String]>,
        head: Option<&FamilyHead>,
    ) -> Option<bool> {
        self.find_process_wide_rule_for(process_name, process_path, services, head)
            .map(|rule| rule.limit_each_process || is_host_program(process_name, process_path))
    }

    /// Whether the rule deciding the whole process leaves it out of the whole-PC limit.
    pub fn skips_pc_limit_for(
        &self,
        process_name: &str,
        process_path: Option<&str>,
        services: Option<&[String]>,
        head: Option<&FamilyHead>,
    ) -> Option<bool> {
        self.find_process_wide_rule_for(process_name, process_path, services, head)
            .map(|rule| rule.skip_pc_limit)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn find_matching_rule_with_connection(
        &self,
        process_name: &str,
        process_path: Option<&str>,
        remote_address: Option<&IpAddr>,
        remote_port: Option<i32>,
        protocol: Option<&str>,
        country_code: Option<&str>,
        resolved_domain: Option<&str>,
        services: Option<&[String]>,
        resolved_domains: Option<&[String]>,
    ) -> Option<BandwidthRule> {
        self.find_matching_rule_full(
            process_name,
            process_path,
            remote_address,
            remote_port,
            protocol,
            country_code,
            resolved_domain,
            services,
            resolved_domains,
            false,
            false,
            None,
        )
    }

    /// Like `find_matching_rule_with_connection`, and with the packet's loopback and past-a-link
    /// flags for the traffic scope, and the family head for rules that include the programs a
    /// program starts. The rule returned is the deciding rule.
    #[allow(clippy::too_many_arguments)]
    pub fn find_matching_rule_full(
        &self,
        process_name: &str,
        process_path: Option<&str>,
        remote_address: Option<&IpAddr>,
        remote_port: Option<i32>,
        protocol: Option<&str>,
        country_code: Option<&str>,
        resolved_domain: Option<&str>,
        services: Option<&[String]>,
        resolved_domains: Option<&[String]>,
        loopback: bool,
        past_a_link: bool,
        head: Option<&FamilyHead>,
    ) -> Option<BandwidthRule> {
        let rules = self.snapshot.load();
        let network = self.network_arc();
        let active_profile = self.active_profile();
        let now = (self.utc_now)();
        let scope = remote_address.map(|address| traffic_scope::scope_of(*address, loopback, past_a_link));
        let resolver = self.publisher_resolver();
        for rule in rules.iter() {
            if rule.is_active_for(now, network.as_deref(), &active_profile)
                && self.rule_covers(rule, process_name, process_path, services, head, resolver.as_ref())
                && rule.matches_connection_in_scope(remote_address, remote_port, protocol, scope)
                && rule.matches_country(country_code)
                && rule.matches_domain_aliases(resolved_domain, resolved_domains)
            {
                return Some(rule.clone());
            }
        }
        None
    }

    /// The side of the network a remote address is on, for callers that classify before matching.
    pub fn scope_of(remote: IpAddr, loopback: bool, past_a_link: bool) -> TrafficScope {
        traffic_scope::scope_of(remote, loopback, past_a_link)
    }

    pub fn get_rules_by_group(&self, group_name: &str) -> Vec<BandwidthRule> {
        self.inner
            .read()
            .rules
            .iter()
            .filter(|r| r.group_name.as_deref().is_some_and(|g| g.eq_ignore_ascii_case(group_name)))
            .cloned()
            .collect()
    }

    pub fn get_group_names(&self) -> Vec<String> {
        let inner = self.inner.read();
        let mut seen = HashSet::new();
        let mut names: Vec<String> = Vec::new();
        for rule in &inner.rules {
            if let Some(group) = &rule.group_name {
                let key = group.to_lowercase();
                if seen.insert(key) {
                    names.push(group.clone());
                }
            }
        }
        names.sort();
        names
    }

    pub fn load_rules(&self, file_path: &Path) -> Result<(), RuleError> {
        if !file_path.exists() {
            return Ok(());
        }
        let json = std::fs::read_to_string(file_path)?;
        let parsed: Vec<Option<BandwidthRule>> = match serde_json::from_str::<RuleFileEnvelope>(&json) {
            Ok(envelope) => match envelope.rules {
                Some(rules) => rules,
                None => serde_json::from_str(&json)?,
            },
            Err(_) => serde_json::from_str(&json)?,
        };
        let mut rules: Vec<BandwidthRule> = parsed.into_iter().flatten().collect();
        for rule in &mut rules {
            rule.normalize_note();
        }
        give_each_its_own_id(&mut rules);
        let removed_lately = load_removed(&removed_rules_path(file_path));
        {
            let mut inner = self.inner.write();
            inner.rules.clear();
            inner.order.clear();
            inner.removed_order.clear();
            for rule in rules {
                insert_locked(&mut inner, rule);
            }
            remember_removed(&mut inner, removed_lately, &(self.utc_now));
            sort_by_priority_locked(&mut inner);
            self.publish_snapshot(&inner);
        }
        Ok(())
    }

    pub fn save_rules(&self, file_path: &Path) -> Result<(), RuleError> {
        let (snapshot, removed) = {
            let inner = self.inner.read();
            let snapshot = inner.rules.clone();
            let mut removed: Vec<RemovedEntry> = inner.removed_order.values().cloned().collect();
            removed.sort_by_key(|r| r.removed_at_counter);
            let removed = removed
                .into_iter()
                .map(|r| RemovedFileEntry {
                    removed_at: r.removed_utc,
                    rule: Some(r.rule),
                })
                .collect::<Vec<_>>();
            (snapshot, removed)
        };

        if let Some(directory) = file_path.parent() {
            if !directory.as_os_str().is_empty() {
                std::fs::create_dir_all(directory)?;
            }
        }
        let envelope = RuleFileEnvelope {
            version: Some(1),
            rules: Some(snapshot.into_iter().map(Some).collect()),
        };
        let json = serde_json::to_string_pretty(&envelope)?;
        let temp_path = temp_path_for(file_path);
        std::fs::write(&temp_path, json)?;
        std::fs::rename(&temp_path, file_path)?;
        save_removed(&removed_rules_path(file_path), &removed);
        Ok(())
    }

    pub fn export_rules(&self) -> Result<String, RuleError> {
        let snapshot = self.inner.read().rules.clone();
        Ok(serde_json::to_string_pretty(&snapshot)?)
    }

    pub fn import_rules(&self, json: &str, replace: bool) -> Result<(), RuleError> {
        let parsed: Vec<Option<BandwidthRule>> = serde_json::from_str(json)?;
        // A null entry is refused before ids are given out, which reads every rule.
        if parsed.iter().any(|r| r.is_none()) {
            return Err(RuleError("A rule in the list is empty.".to_string()));
        }
        let mut rules: Vec<BandwidthRule> = parsed.into_iter().flatten().collect();
        for rule in &mut rules {
            rule.normalize_note();
        }
        give_each_its_own_id(&mut rules);

        let changed;
        {
            let mut inner = self.inner.write();
            // Checked against the rules before any of them change, so a file can carry an old
            // rule back over itself but can't bring in a new one like it.
            for (i, rule) in rules.iter().enumerate() {
                let existing = inner
                    .rules
                    .iter()
                    .find(|r| r.id == rule.id)
                    .cloned()
                    .or_else(|| inner.removed_order.get(&rule.id).map(|r| r.rule.clone()));
                let result = validate_rule(rule, existing.as_ref())
                    .and_then(|_| refuse_new_service_host_rule(rule, existing.as_ref()));
                if let Err(error) = result {
                    // One rule stops the whole file, so the reason says which one.
                    return Err(RuleError(format!(
                        "Rule {} in the list{} was turned away, so nothing was imported. {}",
                        i + 1,
                        label_of(rule),
                        error
                    )));
                }
            }
            changed = !rules.is_empty() || (replace && !inner.rules.is_empty());
            if replace {
                inner.rules.clear();
                inner.order.clear();
                inner.removed_order.clear();
            }
            // An imported rule that is already here replaces it, so importing the same file
            // twice doesn't leave two copies sharing one id.
            for rule in rules {
                if let Some(index) = inner.rules.iter().position(|r| r.id == rule.id) {
                    inner.rules[index] = rule.clone();
                    count_quota_stop_locked(&mut inner, &rule);
                } else {
                    insert_locked(&mut inner, rule);
                }
            }
            sort_by_priority_locked(&mut inner);
            self.publish_snapshot(&inner);
        }
        if changed {
            self.notify_rules_changed();
        }
        Ok(())
    }

    fn publish_snapshot(&self, inner: &Inner) {
        self.snapshot.store(Arc::new(inner.rules.clone()));
    }
}

fn insert_locked(inner: &mut Inner, rule: BandwidthRule) {
    let place = match inner.removed_order.remove(&rule.id) {
        Some(removed) => removed.place,
        None => {
            let place = inner.next_order;
            inner.next_order += 1;
            place
        }
    };
    inner.order.insert(rule.id, place);
    count_quota_stop_locked(inner, &rule);
    inner.rules.push(rule);
}

fn count_quota_stop_locked(inner: &mut Inner, rule: &BandwidthRule) {
    if quota_tracker::counts(rule) {
        return;
    }
    if inner.quota_stops.len() >= MAX_QUOTA_STOPS && !inner.quota_stops.contains_key(&rule.id) {
        let present: HashSet<Uuid> = inner.rules.iter().map(|r| r.id).collect();
        inner.quota_stops.retain(|id, _| present.contains(id));
    }
    *inner.quota_stops.entry(rule.id).or_insert(0) += 1;
}

/// Highest priority first, and rules of equal priority in their own order, since the first one
/// that matches wins.
fn sort_by_priority_locked(inner: &mut Inner) {
    let order = &inner.order;
    inner.rules.sort_by(|a, b| {
        b.priority.cmp(&a.priority).then_with(|| {
            let ao = order.get(&a.id).copied().unwrap_or(i64::MAX);
            let bo = order.get(&b.id).copied().unwrap_or(i64::MAX);
            ao.cmp(&bo)
        })
    });
}

fn refuse_new_service_host_rule(rule: &BandwidthRule, existing: Option<&BandwidthRule>) -> Result<(), RuleError> {
    if rule.targets_service_host() && !existing.is_some_and(|e| e.targets_service_host()) {
        return Err(RuleError(
            "svchost runs Windows services, often several in one process. Limit one of them by its service name instead."
                .to_string(),
        ));
    }
    Ok(())
}

fn is_blank(value: &str) -> bool {
    value.trim().is_empty()
}

fn validate_rule(rule: &BandwidthRule, existing: Option<&BandwidthRule>) -> Result<(), RuleError> {
    if rule.download_bytes_per_second < 0 || rule.upload_bytes_per_second < 0 {
        return Err(RuleError("Download and upload rates cannot be negative.".to_string()));
    }
    // A rule that replaces one which already had a bad value may keep it (rules.json is loaded
    // without these checks, so an old rule can still be turned off or renamed); a new value is
    // always checked.
    if let Some(filter) = &rule.remote_port_filter {
        if let Some(wrong) = filter.error() {
            if existing.and_then(|e| e.remote_port_filter.as_ref()) != Some(filter) {
                return Err(RuleError(format!("{wrong} Leave the filter out for any port.")));
            }
        }
    }
    if let Some(filter) = &rule.remote_address_filter {
        if !is_blank(filter)
            && !BandwidthRule::is_valid_remote_address_filter(filter)
            && existing.and_then(|e| e.remote_address_filter.as_deref()) != Some(filter.as_str())
        {
            return Err(RuleError(format!(
                "\"{filter}\" is not a valid IP address or CIDR. Leave the filter out for any address."
            )));
        }
    }
    if let Some(protocol) = &rule.protocol_filter {
        if !BandwidthRule::is_valid_protocol_filter(protocol)
            && existing.and_then(|e| e.protocol_filter.as_deref()) != Some(protocol.as_str())
        {
            return Err(RuleError(format!(
                "\"{protocol}\" isn't a protocol a rule can filter by. Use Tcp or Udp, or leave the filter out for both."
            )));
        }
    }
    if let Some(domain) = &rule.dns_domain_filter {
        if !BandwidthRule::is_valid_domain_filter(domain)
            && existing.and_then(|e| e.dns_domain_filter.as_deref()) != Some(domain.as_str())
        {
            return Err(RuleError(format!(
                "\"{domain}\" isn't a domain name. Use one like example.com, or *.example.com for everything under it, or leave the filter out."
            )));
        }
    }
    if rule.quota.as_ref().is_some_and(|q| q.limit_bytes < 0) {
        return Err(RuleError("Quota limit cannot be negative.".to_string()));
    }
    if let Some(quota) = &rule.quota {
        if !(1..=31).contains(&quota.reset_day)
            && existing.and_then(|e| e.quota.as_ref()).map(|q| q.reset_day) != Some(quota.reset_day)
        {
            return Err(RuleError(format!(
                "Quota resetDay {} must be a day of the month, from 1 to 31.",
                quota.reset_day
            )));
        }
        use onl_core::models::QuotaAction;
        if quota.on_exceeded == QuotaAction::Throttle
            && quota.throttle_bytes_per_second <= 0
            && !(existing
                .and_then(|e| e.quota.as_ref())
                .is_some_and(|before| {
                    before.on_exceeded == QuotaAction::Throttle
                        && before.throttle_bytes_per_second == quota.throttle_bytes_per_second
                }))
        {
            return Err(RuleError(
                "A quota that slows the app down once it's used up needs a throttle speed above 0."
                    .to_string(),
            ));
        }
    }
    if let Some(schedule) = &rule.schedule {
        if schedule.has_wrong_more_hours()
            && existing.and_then(|e| e.schedule.as_ref()).is_none_or(|s| !s.has_wrong_more_hours())
        {
            return Err(RuleError(
                "Each of the moreHours in a schedule needs a startTime and an endTime, and so does the schedule they're in."
                    .to_string(),
            ));
        }
    }
    // A blank name matches no network, so the rule would never apply and nothing would say why.
    if let Some(networks) = &rule.network_names {
        if networks.iter().any(|n| is_blank(n)) {
            let existing_networks = existing.and_then(|e| e.network_names.as_deref());
            let same = match (existing_networks, Some(networks.as_slice())) {
                (Some(a), Some(b)) => a == b,
                _ => false,
            };
            if !same {
                return Err(RuleError(
                    "A network name can't be empty. Use the network's name as Windows shows it in Settings, or leave it out."
                        .to_string(),
                ));
            }
        }
    }
    if let Some(countries) = &rule.country_filter {
        let same_as_before = existing.and_then(|e| e.country_filter.as_deref()) == Some(countries.as_slice());
        if !same_as_before {
            if countries.iter().any(|c| is_blank(c)) {
                return Err(RuleError("A country code in CountryFilter can't be empty.".to_string()));
            }
            if let Some(wrong) = countries
                .iter()
                .find(|code| code.trim().chars().count() != 2 || !code.trim().chars().all(|c| c.is_ascii_alphabetic()))
            {
                return Err(RuleError(format!(
                    "\"{wrong}\" isn't a country code. Use the two-letter ones, like US or DE."
                )));
            }
        }
    }
    let note = rule.note.as_deref().map(str::trim).filter(|n| !n.is_empty());
    if let Some(note) = note {
        let before = existing
            .and_then(|e| e.note.as_deref())
            .map(str::trim)
            .filter(|n| !n.is_empty());
        if note.chars().count() > BandwidthRule::MAX_NOTE_LENGTH && Some(note) != before {
            return Err(RuleError(format!(
                "A note can have at most {} characters. This one has {}.",
                BandwidthRule::MAX_NOTE_LENGTH,
                note.chars().count()
            )));
        }
    }
    if rule.include_children
        && !rule.can_include_children()
        && existing.is_none_or(|e| !e.include_children)
    {
        return Err(RuleError(
            if rule.service_name.is_none() {
                "Windows starts most programs from this one, so a rule on it can't include the programs it starts."
            } else {
                "A rule on a service can't include the programs it starts."
            }
            .to_string(),
        ));
    }
    if let Some(service) = &rule.service_name {
        // A service rule covers whatever process the service runs in, so a name or path beside
        // it would only make the rule match less than it says.
        if rule.process_name.as_deref().is_some_and(|n| !is_blank(n))
            || rule.process_path.as_deref().is_some_and(|p| !is_blank(p))
        {
            return Err(RuleError("A rule on a service can't also name a process or a path.".to_string()));
        }
        if service.chars().count() > 256 || service.contains('/') || service.contains('\\') {
            return Err(RuleError(format!("\"{service}\" isn't a Windows service name.")));
        }
        if ProtectedProcesses::is_networking_service(service)
            && !existing
                .and_then(|e| e.service_name.as_deref())
                .is_some_and(|s| s.eq_ignore_ascii_case(service))
        {
            return Err(RuleError(format!(
                "{service} is part of Windows networking, so no rule can block or slow it."
            )));
        }
        return Ok(());
    }
    let no_name = rule.process_name.as_deref().is_none_or(is_blank);
    let no_path = rule.process_path.as_deref().is_none_or(is_blank);
    if no_name && no_path {
        return Err(RuleError(
            "Rule must specify at least ProcessName or ProcessPath, or a ServiceName.".to_string(),
        ));
    }
    Ok(())
}

/// A rule as a reason names it: its name when it has one, and what it's on.
fn label_of(rule: &BandwidthRule) -> String {
    let name = (!rule.name.trim().is_empty()).then(|| format!("\"{}\"", rule.name));
    let target = if rule.service_name.as_deref().is_some_and(|s| !is_blank(s)) {
        Some(format!("service {}", rule.service_name.as_deref().unwrap_or("")))
    } else if rule.process_path.as_deref().is_some_and(|p| !is_blank(p)) {
        rule.process_path.clone()
    } else if rule.process_name.as_deref().is_some_and(|n| !is_blank(n)) {
        rule.process_name.clone()
    } else {
        None
    };
    match (name, target) {
        (Some(n), Some(t)) => format!(" ({n} on {t})"),
        (Some(n), None) => format!(" ({n})"),
        (None, Some(t)) => format!(" ({t})"),
        (None, None) => String::new(),
    }
}

/// Gives a rule a new id when it has none or an earlier rule in `rules` has it. The new id comes
/// from the old one and how many times it was seen, so loading or importing the same file again
/// gives the same ids, and an import replaces those rules instead of adding them again.
fn give_each_its_own_id(rules: &mut [BandwidthRule]) {
    let mut taken: HashSet<Uuid> = rules.iter().filter(|r| !r.id.is_nil()).map(|r| r.id).collect();
    let mut kept: HashSet<Uuid> = HashSet::new();
    let mut times_seen: HashMap<Uuid, i32> = HashMap::new();
    for rule in rules.iter_mut() {
        if !rule.id.is_nil() && kept.insert(rule.id) {
            continue;
        }
        let original = rule.id;
        let mut count = times_seen.get(&original).copied().unwrap_or(0);
        let id = loop {
            let id = if original.is_nil() {
                Uuid::new_v4()
            } else {
                count += 1;
                derived_id(original, count)
            };
            if taken.insert(id) {
                break id;
            }
        };
        times_seen.insert(original, count);
        rule.id = id;
    }
}

/// SHA-256 of the .NET GUID byte layout (little-endian for the first three fields) followed by
/// the occurrence number as a little-endian 32-bit integer; the first 16 bytes become the new GUID.
fn derived_id(original: Uuid, occurrence: i32) -> Uuid {
    let mut input = [0u8; 20];
    input[..16].copy_from_slice(&original.to_bytes_le());
    input[16..].copy_from_slice(&occurrence.to_le_bytes());
    let hash = Sha256::digest(input);
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&hash[..16]);
    Uuid::from_bytes_le(bytes)
}

fn removed_rules_path(rules_path: &Path) -> PathBuf {
    rules_path.with_extension("removed.json")
}

fn temp_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".tmp");
    PathBuf::from(os)
}

fn remember_removed(inner: &mut Inner, removed_lately: Vec<RemovedFileEntry>, utc_now: &dyn Fn() -> DateTime<Utc>) {
    let now = utc_now();
    let mut sorted = removed_lately;
    sorted.sort_by_key(|r| r.removed_at);
    for removed in sorted {
        let Some(rule) = removed.rule else { continue };
        if rule.id.is_nil() || inner.order.contains_key(&rule.id) || inner.removed_order.len() >= MAX_REMEMBERED {
            continue;
        }
        // A clock set back since counts the same as one gone forward.
        if (now - removed.removed_at).num_seconds().abs() > REMOVED_KEPT_ACROSS_RESTART_MINUTES * 60 {
            continue;
        }
        let place = inner.next_order;
        inner.next_order += 1;
        let counter = inner.removals;
        inner.removals += 1;
        inner.removed_order.insert(
            rule.id,
            RemovedEntry {
                place,
                removed_at_counter: counter,
                rule,
                removed_utc: removed.removed_at,
            },
        );
    }
}

fn load_removed(path: &Path) -> Vec<RemovedFileEntry> {
    if !path.exists() {
        return Vec::new();
    }
    let read = std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<RemovedRuleFile>(&text).ok());
    let mut removed: Vec<RemovedFileEntry> = read
        .and_then(|file| file.removed)
        .map(|list| list.into_iter().flatten().collect())
        .unwrap_or_default();
    removed.sort_by_key(|r| r.removed_at);
    removed
}

fn save_removed(path: &Path, removed: &[RemovedFileEntry]) {
    if removed.is_empty() {
        let _ = std::fs::remove_file(path);
        return;
    }
    let file = RemovedRuleFile {
        version: 1,
        removed: Some(removed.iter().cloned().map(Some).collect()),
    };
    let Ok(json) = serde_json::to_string_pretty(&file) else {
        return;
    };
    let temp_path = temp_path_for(path);
    if std::fs::write(&temp_path, json).is_ok() {
        let _ = std::fs::rename(&temp_path, path);
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct RuleFileEnvelope {
    #[serde(default)]
    #[allow(dead_code)]
    version: Option<i32>,
    #[serde(default)]
    rules: Option<Vec<Option<BandwidthRule>>>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct RemovedRuleFile {
    #[serde(default = "default_version")]
    version: i32,
    #[serde(default)]
    removed: Option<Vec<Option<RemovedFileEntry>>>,
}

fn default_version() -> i32 {
    1
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct RemovedFileEntry {
    removed_at: DateTime<Utc>,
    rule: Option<BandwidthRule>,
}


#[cfg(test)]
mod tests {
    use super::*;
    use onl_core::models::{QuotaAction, QuotaConfig, RuleAction, RuleSchedule, TimeOfDay};
    use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

    fn rule(name: &str) -> BandwidthRule {
        let mut r = BandwidthRule::default();
        r.name = name.to_string();
        r.process_name = Some(name.to_string());
        r.download_bytes_per_second = 1000;
        r
    }

    #[test]
    fn add_validates_and_reids_duplicates() {
        let engine = RuleEngine::new();
        let first = engine.add_rule(rule("steam")).unwrap();
        assert_eq!(first.id, engine.get_all_rules()[0].id);
        let mut copy = first.clone();
        copy.name = "copy".into();
        let second = engine.add_rule(copy).unwrap();
        assert_ne!(second.id, first.id);
        assert_eq!(engine.get_all_rules().len(), 2);
    }

    #[test]
    fn rejects_invalid_rules() {
        let engine = RuleEngine::new();
        let mut negative = rule("x");
        negative.download_bytes_per_second = -1;
        assert_eq!(engine.add_rule(negative).unwrap_err().0, "Download and upload rates cannot be negative.");

        let mut empty = BandwidthRule::default();
        empty.process_name = None;
        assert_eq!(
            engine.add_rule(empty).unwrap_err().0,
            "Rule must specify at least ProcessName or ProcessPath, or a ServiceName."
        );

        let mut bad_port = rule("y");
        bad_port.remote_port_filter = Some(70000.into());
        assert_eq!(
            engine.add_rule(bad_port).unwrap_err().0,
            "Port 70000 doesn't exist. Ports go from 1 to 65535. Leave the filter out for any port."
        );

        let mut bad_ip = rule("z");
        bad_ip.remote_address_filter = Some("not-an-ip".into());
        assert_eq!(
            engine.add_rule(bad_ip).unwrap_err().0,
            "\"not-an-ip\" is not a valid IP address or CIDR. Leave the filter out for any address."
        );

        // 1.3.1: filters that could never match are refused instead of saving a dead rule.
        let mut bad_protocol = rule("proto");
        bad_protocol.protocol_filter = Some("Sctp".into());
        assert!(engine.add_rule(bad_protocol).unwrap_err().0.contains("isn't a protocol a rule can filter by"));
        let mut bad_domain = rule("dom");
        bad_domain.dns_domain_filter = Some("https://example.com/".into());
        assert!(engine.add_rule(bad_domain).unwrap_err().0.contains("isn't a domain name"));
        let mut bad_country = rule("cc");
        bad_country.country_filter = Some(vec!["USA".into()]);
        assert!(engine.add_rule(bad_country).unwrap_err().0.contains("isn't a country code"));
        let mut blank_country = rule("cc2");
        blank_country.country_filter = Some(vec!["US".into(), " ".into()]);
        assert!(engine.add_rule(blank_country).unwrap_err().0.contains("can't be empty"));
        let mut long_note = rule("note");
        long_note.note = Some("x".repeat(BandwidthRule::MAX_NOTE_LENGTH + 1));
        assert!(engine.add_rule(long_note).unwrap_err().0.contains("at most 500 characters"));
        let mut good_note = rule("note2");
        good_note.note = Some("  why this rule exists  ".into());
        assert_eq!(engine.add_rule(good_note).unwrap().note.as_deref(), Some("why this rule exists"));
        let mut blank_note = rule("note3");
        blank_note.note = Some("   ".into());
        assert_eq!(engine.add_rule(blank_note).unwrap().note, None);
        let mut shell_children = rule("children");
        shell_children.process_name = Some("explorer".into());
        shell_children.include_children = true;
        assert!(engine.add_rule(shell_children).unwrap_err().0.contains("can't include the programs it starts"));
        let mut wrong_hours = rule("hours");
        wrong_hours.schedule = Some(onl_core::models::RuleSchedule {
            more_hours: Some(vec![onl_core::models::ScheduleHours::default()]),
            ..Default::default()
        });
        assert!(engine.add_rule(wrong_hours).unwrap_err().0.contains("moreHours"));
        let mut throttle = rule("throttle");
        throttle.quota = Some(onl_core::models::QuotaConfig {
            limit_bytes: 1024,
            on_exceeded: onl_core::models::QuotaAction::Throttle,
            throttle_bytes_per_second: 0,
            ..Default::default()
        });
        assert!(engine.add_rule(throttle).unwrap_err().0.contains("throttle speed above 0"));

        let mut dns = rule("dns");
        dns.process_name = None;
        dns.service_name = Some("Dnscache".into());
        assert_eq!(
            engine.add_rule(dns).unwrap_err().0,
            "Dnscache is part of Windows networking, so no rule can block or slow it."
        );

        let mut svc = rule("svc");
        svc.service_name = Some("BITS".into());
        assert_eq!(
            engine.add_rule(svc).unwrap_err().0,
            "A rule on a service can't also name a process or a path."
        );
    }

    #[test]
    fn service_host_rules_are_refused_but_editable_afterwards() {
        let engine = RuleEngine::new();
        let mut svchost = rule("svchost");
        assert!(engine.add_rule(svchost.clone()).unwrap_err().0.contains("svchost runs Windows services"));
        // A loaded rule on svchost can still be turned off.
        let dir = std::env::temp_dir().join(format!("onl-rules-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rules.json");
        std::fs::write(&path, serde_json::to_string(&vec![svchost.clone()]).unwrap()).unwrap();
        engine.load_rules(&path).unwrap();
        let loaded = engine.get_all_rules();
        assert_eq!(loaded.len(), 1);
        svchost = loaded[0].clone();
        svchost.enabled = false;
        engine.update_rule(svchost).unwrap();
        assert!(!engine.get_all_rules()[0].enabled);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn first_matching_rule_wins_by_priority_then_insertion_order() {
        let engine = RuleEngine::new();
        let mut low = rule("steam");
        low.action = RuleAction::Block;
        low.priority = 0;
        let mut high = rule("steam");
        high.action = RuleAction::Allow;
        high.priority = 5;
        engine.add_rule(low.clone()).unwrap();
        engine.add_rule(high.clone()).unwrap();
        let rules = engine.get_all_rules();
        assert_eq!(rules[0].priority, 5);
        assert_eq!(engine.find_matching_rule("steam", None, None).unwrap().action, RuleAction::Allow);
        let mut later = rule("steam");
        later.action = RuleAction::Limit;
        later.priority = 5;
        engine.add_rule(later).unwrap();
        // Equal priority: the earlier-added rule (Allow) still wins.
        assert_eq!(engine.find_matching_rule("steam", None, None).unwrap().action, RuleAction::Allow);
    }

    #[test]
    fn remove_and_undo_restores_place() {
        let engine = RuleEngine::new();
        let a = engine.add_rule(rule("a")).unwrap();
        let b = engine.add_rule(rule("b")).unwrap();
        let c = engine.add_rule(rule("c")).unwrap();
        engine.remove_rule(b.id);
        assert_eq!(engine.get_all_rules().len(), 2);
        assert!(engine.get_rule(b.id).is_none());
        // Adding it back with its id puts it back in its old place and counts as undo, not new.
        engine.add_rule(b.clone()).unwrap();
        let ids: Vec<Uuid> = engine.get_all_rules().iter().map(|r| r.id).collect();
        assert_eq!(ids, vec![a.id, b.id, c.id]);
    }

    #[test]
    fn try_update_does_not_add_missing_rules() {
        let engine = RuleEngine::new();
        assert!(!engine.try_update_rule(rule("ghost")).unwrap());
        assert!(engine.get_all_rules().is_empty());
        let a = engine.add_rule(rule("a")).unwrap();
        let mut changed = a.clone();
        changed.download_bytes_per_second = 500;
        assert!(engine.try_update_rule(changed).unwrap());
        assert_eq!(engine.get_rule(a.id).unwrap().download_bytes_per_second, 500);
    }

    #[test]
    fn scheduling_and_network_conditions_gate_matches() {
        let clock = Arc::new(Mutex::new(Utc::now()));
        let clock_clone = clock.clone();
        let engine = RuleEngine::with_clock(Box::new(move || *clock_clone.lock()));
        let mut r = rule("steam");
        r.metered_only = true;
        let saved = engine.add_rule(r).unwrap();
        let unmetered = NetworkState { metered_by_user: None, metered: false, network_names: vec![] };
        let metered = NetworkState { metered_by_user: None, metered: true, network_names: vec![] };
        engine.set_network(Some(unmetered));
        assert!(engine.find_matching_rule("steam", None, None).is_none());
        assert!(engine.has_rule_for("steam", None, None));
        engine.set_network(Some(metered));
        assert!(engine.find_matching_rule("steam", None, None).is_some());

        // Schedule: only active in a window around "now" in local time: from the top of the
        // previous hour to the end of the next one (wrapping past midnight works too).
        let _ = saved;
        let mut scheduled = rule("zoom");
        let local = chrono::Local::now();
        let hour = local.format("%H").to_string().parse::<u32>().unwrap();
        let start = TimeOfDay::from_hms((hour + 23) % 24, 0, 0).unwrap();
        let end = TimeOfDay::from_hms((hour + 1) % 24, 59, 59).unwrap();
        scheduled.schedule = Some(RuleSchedule {
            start_time: Some(start),
            end_time: Some(end),
            more_hours: None,
            active_days: None,
        });
        engine.add_rule(scheduled).unwrap();
        assert!(engine.find_matching_rule("zoom", None, None).is_some());
    }

    #[test]
    fn export_import_and_roundtrip_file() {
        let engine = RuleEngine::new();
        let mut r = rule("steam");
        r.action = RuleAction::Limit;
        r.download_bytes_per_second = 8192;
        r.quota = Some(QuotaConfig { limit_bytes: 1000, on_exceeded: QuotaAction::Block, ..Default::default() });
        engine.add_rule(r).unwrap();
        let exported = engine.export_rules().unwrap();
        assert!(exported.contains("\"action\": 0"));

        let other = RuleEngine::new();
        other.import_rules(&exported, false).unwrap();
        assert_eq!(other.get_all_rules().len(), 1);
        assert_eq!(other.get_all_rules()[0].process_name.as_deref(), Some("steam"));

        let dir = std::env::temp_dir().join(format!("onl-rules-save-{}", Uuid::new_v4()));
        let path = dir.join("rules.json");
        engine.save_rules(&path).unwrap();
        let third = RuleEngine::new();
        third.load_rules(&path).unwrap();
        assert_eq!(third.get_all_rules().len(), 1);
        assert_eq!(third.get_all_rules()[0].id, engine.get_all_rules()[0].id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn import_with_one_bad_rule_changes_nothing() {
        let engine = RuleEngine::new();
        engine.add_rule(rule("keep")).unwrap();
        let json = r#"[{"name":"good","processName":"good","downloadBytesPerSecond":10},{"name":"bad","processName":"bad","downloadBytesPerSecond":-1}]"#;
        let err = engine.import_rules(json, true).unwrap_err();
        assert!(err.0.starts_with("Rule 2 in the list (\"bad\" on bad) was turned away, so nothing was imported."));
        assert_eq!(engine.get_all_rules().len(), 1);
        assert_eq!(engine.get_all_rules()[0].process_name.as_deref(), Some("keep"));
    }

    #[test]
    fn import_reads_enum_names_and_assigns_duplicate_ids_deterministically() {
        let json = r#"[{"id":"11111111-1111-1111-1111-111111111111","name":"a","processName":"a.exe","action":"Block"},
                       {"id":"11111111-1111-1111-1111-111111111111","name":"b","processName":"b.exe","action":"Allow"}]"#;
        let engine = RuleEngine::new();
        engine.import_rules(json, false).unwrap();
        let rules = engine.get_all_rules();
        assert_eq!(rules.len(), 2);
        assert_ne!(rules[0].id, rules[1].id);
        assert_eq!(rules[0].action, RuleAction::Block);
        assert_eq!(rules[0].process_name.as_deref(), Some("a"));
        assert_eq!(rules[1].id, derived_id(Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(), 1));
        // Importing the same file again replaces the same two rules.
        engine.import_rules(json, false).unwrap();
        assert_eq!(engine.get_all_rules().len(), 2);
    }

    fn engine_at(now: Arc<AtomicI64>) -> RuleEngine {
        RuleEngine::with_clock(Box::new(move || {
            DateTime::<Utc>::from_timestamp(now.load(Ordering::SeqCst), 0).unwrap()
        }))
    }

    #[test]
    fn traffic_scope_filters_by_side_of_network() {
        use onl_core::models::TrafficScope;
        let engine = RuleEngine::new();
        let mut rule = rule("steam");
        rule.traffic_scope = TrafficScope::Internet;
        engine.add_rule(rule).unwrap();
        let remote: IpAddr = "93.184.216.34".parse().unwrap();
        let local: IpAddr = "192.168.1.20".parse().unwrap();
        let found = engine.find_matching_rule_with_connection(
            "steam", None, Some(&remote), Some(443), Some("TCP"), None, None, None, None,
        );
        assert!(found.is_some(), "internet traffic matches an Internet-scope rule");
        let local_found = engine.find_matching_rule_with_connection(
            "steam", None, Some(&local), Some(443), Some("TCP"), None, None, None, None,
        );
        assert!(local_found.is_none(), "local traffic skips an Internet-scope rule");
        // Loopback is neither side, so only an All-scope rule takes it in.
        assert!(engine
            .find_matching_rule_full("steam", None, Some(&remote), Some(443), Some("TCP"), None, None, None, None, true, false, None)
            .is_none());
        // Past a link, a private remote is internet traffic.
        assert!(engine
            .find_matching_rule_full("steam", None, Some(&local), Some(443), Some("TCP"), None, None, None, None, false, true, None)
            .is_some());
        // Without a remote address the scope filter isn't applied.
        assert!(engine
            .find_matching_rule_with_connection("steam", None, None, None, None, None, None, None, None)
            .is_some());
    }

    #[test]
    fn include_children_matches_family_head_and_exposes_flags() {
        let engine = RuleEngine::new();
        let mut launcher = rule("launcher");
        launcher.include_children = true;
        launcher.limit_each_process = false;
        launcher.skip_pc_limit = true;
        engine.add_rule(launcher).unwrap();
        let head = FamilyHead {
            process_id: 10,
            started_at: 5,
            name: "launcher".into(),
            path: Some(r"C:\Games\launcher.exe".into()),
        };
        let found = engine.find_matching_rule_full(
            "helper", Some(r"C:\Temp\helper.exe"), Some(&"93.184.216.34".parse().unwrap()), Some(443), Some("TCP"),
            None, None, None, None, false, false, Some(&head),
        );
        assert_eq!(found.unwrap().process_name.as_deref(), Some("launcher"));
        assert!(engine.has_rule_for_family("helper", None, None, Some(&head)));
        // Child with a rule of its own doesn't use the launcher's rule.
        let mut own = rule("helper");
        own.action = RuleAction::Allow;
        own.priority = 5;
        engine.add_rule(own).unwrap();
        let found = engine.find_matching_rule_full(
            "helper", None, None, None, None, None, None, None, None, false, false, Some(&head),
        );
        assert_eq!(found.unwrap().action, RuleAction::Allow);
        assert_eq!(engine.skips_pc_limit_for("helper", None, None, Some(&head)), Some(false));
        assert_eq!(engine.skips_pc_limit_for("launcher", None, None, None), Some(true));
        assert_eq!(engine.limits_each_process_for("launcher", None, None, None), Some(false));
        // Host programs never share a limit.
        assert!(is_host_program("python3.12", None));
        assert!(is_host_program("java.exe", None));
        assert!(!is_host_program("steam", None));
        let py = rule("python");
        engine.add_rule(py).unwrap();
        assert_eq!(engine.limits_each_process_for("python", None, None, None), Some(true));
    }

    #[test]
    fn match_counters_and_unnamed_connections() {
        let engine = RuleEngine::new();
        let mut rule = rule("browser");
        rule.dns_domain_filter = Some("*.example.com".into());
        let mut rule = engine.add_rule(rule).unwrap();
        assert!(engine.matches_of(rule.id).is_none());
        assert_eq!(engine.unnamed_of(rule.id), 0);
        engine.count_match(rule.id);
        engine.count_match(rule.id);
        let matches = engine.matches_of(rule.id).unwrap();
        assert_eq!(matches.connections, 2);
        assert_eq!(matches.rule_id, rule.id);
        // Unnamed counts only active domain rules the connection fits apart from the name.
        let remote: IpAddr = "93.184.216.34".parse().unwrap();
        let local: IpAddr = "192.168.1.2".parse().unwrap();
        engine.count_unnamed("browser", None, Some(&remote), Some(443), Some("TCP"), None, None, false);
        engine.count_unnamed("other", None, Some(&remote), Some(443), Some("TCP"), None, None, false);
        assert_eq!(engine.unnamed_of(rule.id), 1);
        // Scope counts too.
        rule.traffic_scope = TrafficScope::Internet;
        engine.update_rule(rule.clone()).unwrap();
        engine.count_unnamed("browser", None, Some(&local), Some(443), Some("TCP"), None, None, false);
        assert_eq!(engine.unnamed_of(rule.id), 1);
        // Save/restore keeps the counters.
        let saved = engine.save_matches();
        let other = RuleEngine::new();
        other.add_rule(rule).unwrap();
        other.restore_matches(&saved);
        assert_eq!(other.matches_of(rule_id_of(&other)).unwrap().connections, 2);
    }

    fn rule_id_of(engine: &RuleEngine) -> Uuid {
        engine.get_all_rules()[0].id
    }

    #[test]
    fn reset_day_is_validated_like_the_original() {
        let engine = RuleEngine::new();
        let mut rule = rule("steam");
        rule.quota = Some(QuotaConfig { limit_bytes: 1000, reset_day: 0, ..Default::default() });
        assert!(engine.add_rule(rule.clone()).unwrap_err().0.contains("from 1 to 31"));
        rule.quota.as_mut().unwrap().reset_day = 32;
        assert!(engine.add_rule(rule.clone()).unwrap_err().0.contains("from 1 to 31"));
        rule.quota.as_mut().unwrap().reset_day = 31;
        assert!(engine.add_rule(rule).is_ok());
    }

    #[test]
    fn removed_rules_survive_restart_for_undo() {
        let now = Arc::new(AtomicI64::new(1_700_000_000));
        let engine = engine_at(now.clone());
        let dir = std::env::temp_dir().join(format!("onl-rules-undo-{}", Uuid::new_v4()));
        let path = dir.join("rules.json");
        let r = engine.add_rule(rule("steam")).unwrap();
        engine.save_rules(&path).unwrap();
        engine.remove_rule(r.id);
        engine.save_rules(&path).unwrap();
        assert!(removed_rules_path(&path).exists());

        let restarted = engine_at(now.clone());
        restarted.load_rules(&path).unwrap();
        assert!(restarted.get_all_rules().is_empty());
        // Undo after restart: the id comes back with the rule and its place is accepted.
        let put_back = restarted.add_rule(r.clone()).unwrap();
        assert_eq!(put_back.id, r.id);
        assert_eq!(restarted.get_all_rules().len(), 1);

        // A removal older than ten minutes is not restored after a restart.
        let engine2 = engine_at(now.clone());
        engine2.load_rules(&path).unwrap();
        engine2.remove_rule(r.id);
        engine2.save_rules(&path).unwrap();
        now.fetch_add(11 * 60, Ordering::SeqCst);
        let late = engine_at(now.clone());
        late.load_rules(&path).unwrap();
        let brought_back = late.add_rule(r.clone()).unwrap();
        assert_eq!(late.get_all_rules().len(), 1);
        // Treated as a new rule with its id (not an undo): still valid, but the id is kept only
        // if it was free, which it is; what matters is the old removed entry was dropped.
        assert_eq!(brought_back.id, r.id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn publisher_filter_matches_signed_publisher_and_fails_closed_on_lookalikes() {
        const GOOD: &str = r"C:\Users\me\AppData\Local\Discord\app-1.0.9165\Discord.exe";
        const UNSIGNED: &str = r"C:\Users\me\AppData\Local\Discord\app-1.0.9999\Discord.exe";
        const WRONG: &str = r"C:\Users\me\AppData\Local\Discord\app-1.0.8888\Discord.exe";
        let resolver: PublisherResolver = Arc::new(|path: &str| match path {
            GOOD => Some("Discord Inc.".to_string()),
            UNSIGNED => None,
            WRONG => Some("Shady Corp".to_string()),
            _ => None,
        });
        let engine = RuleEngine::new();
        engine.set_publisher_resolver(Some(resolver));
        let mut rule = rule("Discord");
        rule.process_path = Some(r"C:\Users\me\AppData\Local\Discord\app-*\Discord.exe".into());
        rule.publisher_filter = Some("Discord Inc.".into());
        rule.action = RuleAction::Limit;
        rule.download_bytes_per_second = 256 * 1024;
        engine.add_rule(rule).unwrap();

        let matched = engine.find_matching_rule("Discord", Some(GOOD), None).unwrap();
        assert_eq!(matched.publisher_filter.as_deref(), Some("Discord Inc."));
        assert!(engine.has_rule_for("Discord", Some(GOOD), None));
        // Unsigned binary at matching wildcard path and wrong publisher both fail closed.
        assert!(engine.find_matching_rule("Discord", Some(UNSIGNED), None).is_none());
        assert!(!engine.has_rule_for("Discord", Some(UNSIGNED), None));
        assert!(engine.find_matching_rule("Discord", Some(WRONG), None).is_none());
        assert!(!engine.has_rule_for("Discord", Some(WRONG), None));
        assert!(engine.find_process_wide_rule("Discord", Some(GOOD), None).is_some());
        assert!(engine.find_process_wide_rule("Discord", Some(UNSIGNED), None).is_none());
    }

    #[test]
    fn awaits_publisher_of_only_while_unchecked_and_a_publisher_rule_names_it() {
        let checked = Arc::new(AtomicBool::new(false));
        let engine = RuleEngine::new();
        let checked_for_resolver = checked.clone();
        engine.set_publisher_resolver(Some(Arc::new(move |_| {
            checked_for_resolver.load(Ordering::SeqCst).then(|| "Contoso Ltd.".to_string())
        })));
        let checked_for_unchecked = checked.clone();
        engine.set_publisher_unchecked(Some(Arc::new(move |_| !checked_for_unchecked.load(Ordering::SeqCst))));
        let mut rule = rule("tool");
        rule.publisher_filter = Some("Contoso Ltd.".into());
        rule.action = RuleAction::Allow;
        engine.add_rule(rule).unwrap();

        let app = r"C:\Apps\tool.exe";
        assert!(engine.awaits_publisher_of("tool", Some(app), None));
        assert!(!engine.has_rule_for("tool", Some(app), None), "publisher rules fail closed until checked");
        assert!(!engine.awaits_publisher_of("tool", None, None));
        assert!(!engine.awaits_publisher_of("other", Some(app), None));

        checked.store(true, Ordering::SeqCst);
        assert!(!engine.awaits_publisher_of("tool", Some(app), None));
        assert!(engine.has_rule_for("tool", Some(app), None));
    }
}
