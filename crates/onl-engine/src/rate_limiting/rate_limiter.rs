use super::fair_share::{FairShare, WeightFn};
use super::host_programs::HostPrograms;
use super::token_bucket::TokenBucket;
use crate::clock::{monotonic_ms, ClockFn};
use onl_core::models::{weight_of as priority_weight, TrafficPriority, WholePcLimit};
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::Duration;
use uuid::Uuid;

/// Prefix of budget keys the limiter manages from `set_app`. Explicit shared keys supplied by
/// callers never start with this, so they are left alone when the app of a process changes.
const APP_KEY_PREFIX: &str = "app|";

/// A per-connection rule bucket with no traffic for this long is dropped on the next cleanup.
const FLOW_BUCKET_IDLE_MS: i64 = 120_000;
/// The most per-connection rule buckets kept at once; the stalest are evicted above it.
const MAX_FLOW_BUCKETS: usize = 16_384;
/// How many buckets may exist before idle ones are swept on the next new bucket.
const FLOW_BUCKET_SWEEP_AT: usize = 1_024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowBucketKey {
    rule_id: Uuid,
    flow: i64,
}

#[derive(Default)]
struct FlowBucket {
    download: Option<Arc<TokenBucket>>,
    upload: Option<Arc<TokenBucket>>,
    last_used_ms: i64,
}

#[derive(Default)]
struct RuleRates {
    download: Option<Arc<TokenBucket>>,
    upload: Option<Arc<TokenBucket>>,
}

impl RuleRates {
    fn has(&self, download: i64, upload: i64) -> bool {
        self.download.as_ref().map_or(0, |b| b.refill_bytes_per_second()) == download
            && self.upload.as_ref().map_or(0, |b| b.refill_bytes_per_second()) == upload
    }

    fn bucket(&self, is_upload: bool) -> Option<Arc<TokenBucket>> {
        if is_upload {
            self.upload.clone()
        } else {
            self.download.clone()
        }
    }

    fn has_rate(&self) -> bool {
        self.download.is_some() || self.upload.is_some()
    }
}

/// What a limit lets through each way. The processes of an app hold the same one, under one
/// key, so together they get the limit once. Without a key it's one process's own.
struct Budget {
    key: Option<String>,
    rates: Mutex<RuleRates>,
}

impl Budget {
    fn new(key: Option<String>, rates: RuleRates) -> Arc<Self> {
        Arc::new(Self {
            key,
            rates: Mutex::new(rates),
        })
    }
}

struct ProcessBuckets {
    limit: Option<Arc<Budget>>,
    quota: Option<Arc<Budget>>,
    blocked: bool,
    priority: TrafficPriority,
    skips_pc_limit: bool,
}

impl ProcessBuckets {
    fn none() -> Self {
        Self {
            limit: None,
            quota: None,
            blocked: false,
            priority: TrafficPriority::Normal,
            skips_pc_limit: false,
        }
    }

    fn block_all(priority: TrafficPriority, skips_pc_limit: bool) -> Self {
        Self {
            limit: None,
            quota: None,
            blocked: true,
            priority,
            skips_pc_limit,
        }
    }

    fn bucket(&self, is_upload: bool, quota: bool) -> Option<Arc<TokenBucket>> {
        let budget = if quota { self.quota.as_ref() } else { self.limit.as_ref() }?;
        let rates = budget.rates.lock();
        rates.bucket(is_upload)
    }

    fn has_rate(&self, quota: bool) -> bool {
        let budget = if quota { self.quota.as_ref() } else { self.limit.as_ref() };
        budget.is_some_and(|b| b.rates.lock().has_rate())
    }
}

struct MachineBuckets {
    limit: WholePcLimit,
    download: Option<Arc<TokenBucket>>,
    upload: Option<Arc<TokenBucket>>,
    download_shares: Option<Arc<FairShare>>,
    upload_shares: Option<Arc<FairShare>>,
    /// Three quarters of the limit, for packets that never wait (bare ACKs).
    unheld_download: Option<Arc<TokenBucket>>,
    unheld_upload: Option<Arc<TokenBucket>>,
}

struct AppEntry {
    name: String,
    share_id: u64,
}

#[derive(Default)]
struct AppsState {
    entries: HashMap<u32, AppEntry>,
    last_share_id: u64,
}

struct Inner {
    buckets: Mutex<HashMap<u32, ProcessBuckets>>,
    rule_buckets: Mutex<HashMap<Uuid, RuleRates>>,
    /// One bucket per rule and connection for rules that limit each connection separately.
    flow_buckets: Mutex<HashMap<FlowBucketKey, FlowBucket>>,
    apps: Mutex<AppsState>,
    machine: RwLock<Option<Arc<MachineBuckets>>>,
    /// Limits change one at a time, so two processes of an app can't each make its budget.
    change_lock: Mutex<()>,
    clock_ms: ClockFn,
}

/// Per-process token-bucket rate limiter with optional shared app budgets and a whole-PC limit
/// shared between apps by priority.
#[derive(Clone)]
pub struct ProcessRateLimiter {
    inner: Arc<Inner>,
}

impl Default for ProcessRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessRateLimiter {
    pub fn new() -> Self {
        Self::with_clock(Arc::new(monotonic_ms))
    }

    /// Milliseconds on a monotonic clock; tests pass their own.
    pub fn with_clock(clock_ms: ClockFn) -> Self {
        Self {
            inner: Arc::new(Inner {
                buckets: Mutex::new(HashMap::new()),
                rule_buckets: Mutex::new(HashMap::new()),
                flow_buckets: Mutex::new(HashMap::new()),
                apps: Mutex::new(AppsState {
                    entries: HashMap::new(),
                    last_share_id: u32::MAX as u64,
                }),
                machine: RwLock::new(None),
                change_lock: Mutex::new(()),
                clock_ms,
            }),
        }
    }

    pub fn pc_limit(&self) -> Option<WholePcLimit> {
        self.inner.machine.read().as_ref().map(|m| m.limit)
    }

    /// Three quarters of the limit, for the packets that never wait; see [`charge_whole_pc`].
    fn unheld_rate(bytes_per_second: i64) -> i64 {
        bytes_per_second - bytes_per_second / 4
    }

    pub fn set_pc_limit(&self, limit: Option<WholePcLimit>) {
        let limit = limit.filter(|l| !l.is_off());
        let Some(limit) = limit else {
            *self.inner.machine.write() = None;
            return;
        };
        // A direction whose rate didn't change keeps its bucket, and with it the debt that
        // queued packets wait behind, so changing the other direction lets no burst out.
        let current = self.inner.machine.read().clone();
        let clock = self.inner.clock_ms.clone();
        let weak: Weak<Inner> = Arc::downgrade(&self.inner);
        let weight_of: WeightFn = Arc::new(move |pid| {
            weak.upgrade()
                .map(|inner| priority_weight(inner.priority_of(pid)))
                .unwrap_or(4)
        });
        let machine = MachineBuckets {
            limit,
            download: keep_bucket(
                current.as_ref().and_then(|m| m.download.as_ref()),
                limit.download_bytes_per_second,
                &clock,
            ),
            upload: keep_bucket(
                current.as_ref().and_then(|m| m.upload.as_ref()),
                limit.upload_bytes_per_second,
                &clock,
            ),
            download_shares: keep_shares(
                current.as_ref().and_then(|m| m.download_shares.as_ref()),
                limit.download_bytes_per_second,
                &clock,
                &weight_of,
            ),
            upload_shares: keep_shares(
                current.as_ref().and_then(|m| m.upload_shares.as_ref()),
                limit.upload_bytes_per_second,
                &clock,
                &weight_of,
            ),
            unheld_download: keep_bucket(
                current.as_ref().and_then(|m| m.unheld_download.as_ref()),
                Self::unheld_rate(limit.download_bytes_per_second),
                &clock,
            ),
            unheld_upload: keep_bucket(
                current.as_ref().and_then(|m| m.unheld_upload.as_ref()),
                Self::unheld_rate(limit.upload_bytes_per_second),
                &clock,
            ),
        };
        *self.inner.machine.write() = Some(Arc::new(machine));
    }

    /// The app a process belongs to. The processes of an app take one share of the whole-PC limit
    /// between them; a process with none (`None`) takes a share of its own, such as every process
    /// of a host program or a rule that limits each process.
    ///
    /// A limit the process has under an app-managed key moves with the app, debt included, so
    /// joining or leaving a shared limit lets no burst out.
    pub fn set_app(&self, process_id: u32, app: Option<&str>) {
        // Fast path for the packet loop: the vast majority of packets repeat the same app.
        {
            let apps = self.inner.apps.lock();
            match app {
                None => {
                    if !apps.entries.contains_key(&process_id) {
                        return;
                    }
                }
                Some(name) => {
                    if apps
                        .entries
                        .get(&process_id)
                        .is_some_and(|entry| entry.name == name)
                    {
                        return;
                    }
                }
            }
        }
        let _change = self.inner.change_lock.lock();
        let share_id = {
            let mut apps = self.inner.apps.lock();
            match app {
                None => {
                    apps.entries.remove(&process_id);
                    None
                }
                Some(name) => {
                    if let Some(current) = apps.entries.get(&process_id) {
                        if current.name == name {
                            return;
                        }
                    }
                    let existing = apps
                        .entries
                        .values()
                        .find(|entry| entry.name == name)
                        .map(|entry| entry.share_id);
                    let id = match existing {
                        Some(id) => id,
                        None => {
                            apps.last_share_id += 1;
                            apps.last_share_id
                        }
                    };
                    apps.entries.insert(
                        process_id,
                        AppEntry {
                            name: name.to_string(),
                            share_id: id,
                        },
                    );
                    Some(id)
                }
            }
        };
        _ = share_id;
        self.rehome_app_limit(process_id, app);
    }

    /// Forgets which app a process belonged to, such as when the process has exited, so a
    /// reused process ID doesn't inherit its share.
    pub fn clear_app(&self, process_id: u32) {
        self.inner.apps.lock().entries.remove(&process_id);
    }

    /// The number a process's share of the whole-PC limit goes by: one all of its app's processes
    /// have, or its own ID. An app's number is never a process ID.
    pub fn share_of(&self, process_id: u32) -> u64 {
        self.inner
            .apps
            .lock()
            .entries
            .get(&process_id)
            .map_or(process_id as u64, |entry| entry.share_id)
    }

    fn rehome_app_limit(&self, process_id: u32, app: Option<&str>) {
        let mut buckets = self.inner.buckets.lock();
        let Some(current) = buckets.get(&process_id) else { return };
        let Some(held) = current.limit.as_ref() else { return };
        let app_managed = held
            .key
            .as_deref()
            .is_none_or(|key| key.starts_with(APP_KEY_PREFIX));
        if !app_managed {
            return;
        }
        let target = app.map(|name| format!("{APP_KEY_PREFIX}{name}"));
        if held.key == target {
            return;
        }
        let download = held.rates.lock().download.as_ref().map_or(0, |b| b.refill_bytes_per_second());
        let upload = held.rates.lock().upload.as_ref().map_or(0, |b| b.refill_bytes_per_second());
        let priority = current.priority;
        let skips = current.skips_pc_limit;
        let quota = current.quota.clone();
        let blocked = current.blocked;
        let budget = self.budget_for(
            &buckets,
            Some(held),
            target.as_deref(),
            download,
            upload,
            false,
        );
        buckets.insert(
            process_id,
            ProcessBuckets {
                limit: budget,
                quota,
                blocked,
                priority,
                skips_pc_limit: skips,
            },
        );
    }

    pub fn try_consume(&self, process_id: u32, byte_count: i32, is_upload: bool) -> bool {
        let bucket = {
            let buckets = self.inner.buckets.lock();
            let Some(buckets) = buckets.get(&process_id) else {
                return true;
            };
            if buckets.blocked {
                return false;
            }
            buckets.bucket(is_upload, false)
        };
        bucket.map_or(true, |b| b.try_consume(byte_count))
    }

    pub fn get_delay(&self, process_id: u32, byte_count: i32, is_upload: bool) -> Duration {
        let bucket = {
            let buckets = self.inner.buckets.lock();
            let Some(buckets) = buckets.get(&process_id) else {
                return Duration::ZERO;
            };
            buckets.bucket(is_upload, false)
        };
        bucket.map_or(Duration::ZERO, |b| b.get_delay(byte_count))
    }

    /// Charges a packet to the process's limit and gives how long it has to wait before it goes
    /// out. None means it would wait longer than `max_delay`: it was not charged and should be
    /// dropped. A process without a limit always gets Some(zero), a blocked one always None.
    pub fn try_reserve(
        &self,
        process_id: u32,
        byte_count: i32,
        is_upload: bool,
        max_delay: Duration,
    ) -> Option<Duration> {
        self.try_reserve_with_pc(process_id, byte_count, is_upload, false, max_delay)
    }

    /// Like `try_reserve`, and with `whole_pc` also charges the whole-PC limit. The packet waits
    /// for whichever limit needs longer. When either would make it wait past `max_delay`, neither
    /// is charged.
    pub fn try_reserve_with_pc(
        &self,
        process_id: u32,
        byte_count: i32,
        is_upload: bool,
        whole_pc: bool,
        max_delay: Duration,
    ) -> Option<Duration> {
        self.try_reserve_with_pc_headers(process_id, byte_count, is_upload, whole_pc, max_delay, 0)
    }

    /// Like `try_reserve_with_pc`, and `header_bytes` (the packet's headers and framing) count
    /// toward the whole-PC limit alone, which is about the line rather than the data the app moves.
    pub fn try_reserve_with_pc_headers(
        &self,
        process_id: u32,
        byte_count: i32,
        is_upload: bool,
        whole_pc: bool,
        max_delay: Duration,
        header_bytes: i32,
    ) -> Option<Duration> {
        let mut delay = Duration::ZERO;
        let (app, quota) = {
            let buckets = self.inner.buckets.lock();
            match buckets.get(&process_id) {
                Some(buckets) => {
                    if buckets.blocked {
                        return None;
                    }
                    (buckets.bucket(is_upload, false), buckets.bucket(is_upload, true))
                }
                None => (None, None),
            }
        };

        if let Some(app) = &app {
            delay = app.try_reserve(byte_count, max_delay)?;
        }
        if let Some(quota) = &quota {
            let Some(quota_delay) = quota.try_reserve(byte_count, max_delay) else {
                if let Some(app) = &app {
                    app.refund(byte_count);
                }
                return None;
            };
            delay = delay.max(quota_delay);
        }
        if !whole_pc {
            return Some(delay);
        }
        let Some(shared_delay) = self.try_reserve_shared(
            process_id,
            byte_count + header_bytes,
            is_upload,
            max_delay,
        ) else {
            // Dropped after all, so the app's and quota's limits get their shares back.
            if let Some(quota) = &quota {
                quota.refund(byte_count);
            }
            if let Some(app) = &app {
                app.refund(byte_count);
            }
            return None;
        };
        // It leaves once every limit has room for it.
        Some(delay.max(shared_delay))
    }

    /// Charges only the whole-PC limit, for traffic no app limit applies to. `process_id` 0
    /// stands for traffic that belongs to no managed app.
    pub fn try_reserve_whole_pc(
        &self,
        process_id: u32,
        byte_count: i32,
        is_upload: bool,
        max_delay: Duration,
    ) -> Option<Duration> {
        self.try_reserve_shared(process_id, byte_count, is_upload, max_delay)
    }

    /// Charges the whole-PC limit for a packet that goes out right away whatever the limit has
    /// left, a bare ACK, so the packets after it wait a little longer. These can use up to three
    /// quarters of the limit. Past that they aren't charged, or a fast download's ACKs would
    /// leave a slow upload limit no room for any data.
    pub fn charge_whole_pc(&self, byte_count: i32, is_upload: bool) {
        let Some(machine) = self.inner.machine.read().clone() else {
            return;
        };
        let shared = if is_upload {
            machine.upload.as_ref()
        } else {
            machine.download.as_ref()
        };
        let Some(shared) = shared else {
            return;
        };
        let unheld = if is_upload {
            machine.unheld_upload.as_ref()
        } else {
            machine.unheld_download.as_ref()
        };
        let Some(unheld) = unheld else {
            return;
        };
        if !unheld.try_consume(byte_count) {
            return;
        }
        if let Some(shares) = if is_upload {
            machine.upload_shares.as_ref()
        } else {
            machine.download_shares.as_ref()
        } {
            shares.count_unheld(byte_count);
        }
        let _ = shared.try_reserve(byte_count, Duration::from_secs(86_400));
    }

    /// Charges a connection-filtered rule's own bucket (when `rule_id` is not nil), any active
    /// quota throttle on `process_id`, and optionally the whole-PC limit. Returns None if the
    /// process is blocked or any limit would exceed `max_delay`, leaving every bucket uncharged.
    pub fn try_reserve_rule(
        &self,
        rule_id: Uuid,
        process_id: u32,
        byte_count: i32,
        is_upload: bool,
        whole_pc: bool,
        max_delay: Duration,
        header_bytes: i32,
    ) -> Option<Duration> {
        let mut delay = Duration::ZERO;
        let (quota, rule) = {
            let buckets = self.inner.buckets.lock();
            let quota = match buckets.get(&process_id) {
                Some(pb) => {
                    if pb.blocked {
                        return None;
                    }
                    pb.bucket(is_upload, true)
                }
                None => None,
            };
            let rule = if rule_id != Uuid::nil() {
                let rule_buckets = self.inner.rule_buckets.lock();
                rule_buckets.get(&rule_id).and_then(|rb| rb.bucket(is_upload))
            } else {
                None
            };
            (quota, rule)
        };

        if let Some(rule) = &rule {
            delay = rule.try_reserve(byte_count, max_delay)?;
        }
        if let Some(quota) = &quota {
            let Some(quota_delay) = quota.try_reserve(byte_count, max_delay) else {
                if let Some(rule) = &rule {
                    rule.refund(byte_count);
                }
                return None;
            };
            delay = delay.max(quota_delay);
        }
        if !whole_pc {
            return Some(delay);
        }
        let Some(shared_delay) = self.try_reserve_shared(
            process_id,
            byte_count + header_bytes,
            is_upload,
            max_delay,
        ) else {
            if let Some(quota) = &quota {
                quota.refund(byte_count);
            }
            if let Some(rule) = &rule {
                rule.refund(byte_count);
            }
            return None;
        };
        Some(delay.max(shared_delay))
    }

    /// Finds or creates the bucket a `limit_each_connection` rule gives one connection in one
    /// direction, dropping idle and then stalest buckets when the table has grown too far.
    fn flow_bucket(&self, rule_id: Uuid, flow: i64, is_upload: bool, rate: i64) -> Option<Arc<TokenBucket>> {
        if rate <= 0 {
            return None;
        }
        let now_ms = (self.inner.clock_ms)();
        let mut buckets = self.inner.flow_buckets.lock();
        if buckets.len() >= FLOW_BUCKET_SWEEP_AT {
            buckets.retain(|_, bucket| now_ms.saturating_sub(bucket.last_used_ms) < FLOW_BUCKET_IDLE_MS);
        }
        if buckets.len() >= MAX_FLOW_BUCKETS {
            let mut ages: Vec<(i64, FlowBucketKey)> = buckets
                .iter()
                .map(|(key, bucket)| (bucket.last_used_ms, *key))
                .collect();
            ages.sort_by_key(|(last_used, _)| *last_used);
            let remove = buckets.len() + 1 - MAX_FLOW_BUCKETS;
            for (_, key) in ages.into_iter().take(remove) {
                buckets.remove(&key);
            }
        }
        let key = FlowBucketKey { rule_id, flow };
        let entry = buckets.entry(key).or_default();
        entry.last_used_ms = now_ms;
        let clock = &self.inner.clock_ms;
        let slot = if is_upload { &mut entry.upload } else { &mut entry.download };
        let bucket = match slot {
            Some(current) if current.refill_bytes_per_second() == rate => current.clone(),
            Some(current) => {
                let next = Arc::new(current.with_rate(rate));
                *slot = Some(next.clone());
                next
            }
            None => {
                let next = Arc::new(TokenBucket::with_clock(rate, clock.clone()));
                *slot = Some(next.clone());
                next
            }
        };
        Some(bucket)
    }

    fn clear_flow_buckets_for_rule(&self, rule_id: Uuid) {
        self.inner.flow_buckets.lock().retain(|key, _| key.rule_id != rule_id);
    }

    /// Like [`try_reserve_rule`], but charges the connection's own bucket for a rule that limits
    /// each connection separately. Any quota throttle and the whole-PC limit still apply.
    #[allow(clippy::too_many_arguments)]
    pub fn try_reserve_rule_flow(
        &self,
        rule_id: Uuid,
        flow: i64,
        process_id: u32,
        byte_count: i32,
        is_upload: bool,
        whole_pc: bool,
        max_delay: Duration,
        header_bytes: i32,
    ) -> Option<Duration> {
        let mut delay = Duration::ZERO;
        let (quota, rate) = {
            let buckets = self.inner.buckets.lock();
            let quota = match buckets.get(&process_id) {
                Some(pb) => {
                    if pb.blocked {
                        return None;
                    }
                    pb.bucket(is_upload, true)
                }
                None => None,
            };
            let rate = if rule_id != Uuid::nil() {
                let rule_buckets = self.inner.rule_buckets.lock();
                rule_buckets
                    .get(&rule_id)
                    .and_then(|rb| rb.bucket(is_upload))
                    .map_or(0, |bucket| bucket.refill_bytes_per_second())
            } else {
                0
            };
            (quota, rate)
        };
        let rule = self.flow_bucket(rule_id, flow, is_upload, rate);

        if let Some(rule) = &rule {
            delay = rule.try_reserve(byte_count, max_delay)?;
        }
        if let Some(quota) = &quota {
            let Some(quota_delay) = quota.try_reserve(byte_count, max_delay) else {
                if let Some(rule) = &rule {
                    rule.refund(byte_count);
                }
                return None;
            };
            delay = delay.max(quota_delay);
        }
        if !whole_pc {
            return Some(delay);
        }
        let Some(shared_delay) = self.try_reserve_shared(
            process_id,
            byte_count + header_bytes,
            is_upload,
            max_delay,
        ) else {
            if let Some(quota) = &quota {
                quota.refund(byte_count);
            }
            if let Some(rule) = &rule {
                rule.refund(byte_count);
            }
            return None;
        };
        Some(delay.max(shared_delay))
    }

    pub fn set_rule_limit(&self, rule_id: Uuid, download_bytes_per_second: i64, upload_bytes_per_second: i64) {
        let download = download_bytes_per_second.max(0);
        let upload = upload_bytes_per_second.max(0);
        let mut rule_buckets = self.inner.rule_buckets.lock();
        if download == 0 && upload == 0 {
            rule_buckets.remove(&rule_id);
            drop(rule_buckets);
            self.clear_flow_buckets_for_rule(rule_id);
            return;
        }
        let clock = &self.inner.clock_ms;
        let changed = match rule_buckets.get(&rule_id) {
            Some(current) if current.has(download, upload) => false,
            Some(current) => {
                let next = RuleRates {
                    download: keep_bucket(current.download.as_ref(), download, clock),
                    upload: keep_bucket(current.upload.as_ref(), upload, clock),
                };
                rule_buckets.insert(rule_id, next);
                true
            }
            None => {
                rule_buckets.insert(
                    rule_id,
                    RuleRates {
                        download: (download > 0).then(|| Arc::new(TokenBucket::with_clock(download, clock.clone()))),
                        upload: (upload > 0).then(|| Arc::new(TokenBucket::with_clock(upload, clock.clone()))),
                    },
                );
                true
            }
        };
        drop(rule_buckets);
        if changed {
            // A changed rate starts each connection fresh at the new rate, like the shared rule
            // bucket does for the rule as a whole.
            self.clear_flow_buckets_for_rule(rule_id);
        }
    }

    pub fn sync_rule_limits(&self, active_limits: &HashMap<Uuid, (i64, i64)>) {
        for (rule_id, (download, upload)) in active_limits {
            self.set_rule_limit(*rule_id, *download, *upload);
        }
        let mut rule_buckets = self.inner.rule_buckets.lock();
        let known: Vec<Uuid> = rule_buckets.keys().copied().collect();
        let mut removed: Vec<Uuid> = Vec::new();
        for rule_id in known {
            if !active_limits.contains_key(&rule_id) {
                rule_buckets.remove(&rule_id);
                removed.push(rule_id);
            }
        }
        drop(rule_buckets);
        for rule_id in removed {
            self.clear_flow_buckets_for_rule(rule_id);
        }
    }

    pub fn has_rule_rate_limit(&self, rule_id: Uuid, is_upload: bool) -> bool {
        let rule_buckets = self.inner.rule_buckets.lock();
        rule_buckets.get(&rule_id).is_some_and(|rb| rb.bucket(is_upload).is_some())
    }

    pub fn set_quota_throttle(&self, process_id: u32, bytes_per_second: i64) {
        self.set_quota_throttle_shared(process_id, bytes_per_second, None);
    }

    /// Like `set_quota_throttle`, and processes given the same `shared_by` get the throttle once
    /// between them. None gives the throttle to the process itself.
    pub fn set_quota_throttle_shared(&self, process_id: u32, bytes_per_second: i64, shared_by: Option<&str>) {
        let rate = bytes_per_second.max(0);
        let _change = self.inner.change_lock.lock();
        let mut buckets = self.inner.buckets.lock();
        if rate == 0 {
            if let Some(current) = buckets.get_mut(&process_id) {
                current.quota = None;
            }
            return;
        }
        let held = buckets.get(&process_id).and_then(|b| b.quota.clone());
        let budget = self.budget_for(&buckets, held.as_ref(), shared_by, rate, rate, true);
        match buckets.get_mut(&process_id) {
            Some(current) => current.quota = budget,
            None => {
                let mut entry = ProcessBuckets::none();
                entry.quota = budget;
                buckets.insert(process_id, entry);
            }
        }
    }

    pub fn has_quota_throttle(&self, process_id: u32) -> bool {
        self.inner
            .buckets
            .lock()
            .get(&process_id)
            .is_some_and(|b| b.quota.is_some())
    }

    /// Charges the app's share of the whole-PC limit, then the limit itself, which still caps
    /// the total while shares are being worked out again. None leaves both uncharged.
    fn try_reserve_shared(
        &self,
        process_id: u32,
        byte_count: i32,
        is_upload: bool,
        max_delay: Duration,
    ) -> Option<Duration> {
        let Some(machine) = self.inner.machine.read().clone() else {
            return Some(Duration::ZERO);
        };
        let (shared, shares) = if is_upload {
            (&machine.upload, &machine.upload_shares)
        } else {
            (&machine.download, &machine.download_shares)
        };
        let Some(shared) = shared else {
            return Some(Duration::ZERO);
        };
        let share_id = self.share_of(process_id);
        let share_delay = match shares.as_ref() {
            Some(shares) => shares.try_reserve(share_id, process_id, byte_count, max_delay)?,
            None => Duration::ZERO,
        };
        let Some(delay) = shared.try_reserve(byte_count, max_delay) else {
            if let Some(shares) = shares.as_ref() {
                shares.refund(share_id, byte_count);
            }
            return None;
        };
        Some(delay.max(share_delay))
    }

    /// How the process shares the whole-PC limit. It lasts until `remove_limit`, and a block or
    /// a change of rates keeps it.
    pub fn set_priority(&self, process_id: u32, priority: TrafficPriority) {
        let _change = self.inner.change_lock.lock();
        let mut buckets = self.inner.buckets.lock();
        match buckets.get_mut(&process_id) {
            Some(current) => current.priority = priority,
            None => {
                let mut entry = ProcessBuckets::none();
                entry.priority = priority;
                buckets.insert(process_id, entry);
            }
        }
    }

    pub fn priority_of(&self, process_id: u32) -> TrafficPriority {
        self.inner.priority_of(process_id)
    }

    /// Leaves the process out of the whole-PC limit, for as long as `set_priority` lasts.
    pub fn set_skips_pc_limit(&self, process_id: u32, skips: bool) {
        let _change = self.inner.change_lock.lock();
        let mut buckets = self.inner.buckets.lock();
        match buckets.get_mut(&process_id) {
            Some(current) => current.skips_pc_limit = skips,
            None => {
                let mut entry = ProcessBuckets::none();
                entry.skips_pc_limit = skips;
                buckets.insert(process_id, entry);
            }
        }
    }

    pub fn skips_pc_limit(&self, process_id: u32) -> bool {
        self.inner
            .buckets
            .lock()
            .get(&process_id)
            .is_some_and(|b| b.skips_pc_limit)
    }

    /// The rates a process is limited to, 0 for a direction without a limit. None when the
    /// process has no entry (no limit, block or priority).
    pub fn try_get_limit(&self, process_id: u32) -> Option<(i64, i64)> {
        let buckets = self.inner.buckets.lock();
        let buckets = buckets.get(&process_id)?;
        let limit = buckets.limit.as_ref().map(|b| b.rates.lock().clone_rates());
        let quota = buckets.quota.as_ref().map(|b| b.rates.lock().clone_rates());
        let (mut download, mut upload) = limit.unwrap_or((0, 0));
        if let Some((qd, qu)) = quota {
            download = tighter(download, qd);
            upload = tighter(upload, qu);
        }
        Some((download, upload))
    }

    pub fn set_limit(&self, process_id: u32, download_bytes_per_second: i64, upload_bytes_per_second: i64) {
        // Keep a key managed from the app when the reconciler updates a process's rate.
        let _change = self.inner.change_lock.lock();
        let keep_app_key = {
            let buckets = self.inner.buckets.lock();
            let existing = buckets
                .get(&process_id)
                .and_then(|b| b.limit.as_ref())
                .and_then(|budget| budget.key.clone());
            if existing
                .as_deref()
                .is_some_and(|key| !key.starts_with(APP_KEY_PREFIX))
            {
                // An explicit shared key from a caller of set_limit_shared is replaced by an own
                // limit here, as the upstream overload does.
                None
            } else if existing
                .as_deref()
                .is_some_and(|key| key.starts_with(APP_KEY_PREFIX))
            {
                existing
            } else {
                self.inner
                    .apps
                    .lock()
                    .entries
                    .get(&process_id)
                    .map(|entry| format!("{APP_KEY_PREFIX}{}", entry.name))
            }
        };
        self.apply_limit_locked(
            process_id,
            download_bytes_per_second,
            upload_bytes_per_second,
            keep_app_key,
        );
    }

    /// Like `set_limit`, and processes given the same `shared_by` get the rates once between
    /// them. None gives the process the limit to itself.
    pub fn set_limit_shared(
        &self,
        process_id: u32,
        download_bytes_per_second: i64,
        upload_bytes_per_second: i64,
        shared_by: Option<&str>,
    ) {
        let _change = self.inner.change_lock.lock();
        self.apply_limit_locked(
            process_id,
            download_bytes_per_second,
            upload_bytes_per_second,
            shared_by.map(str::to_string),
        );
    }

    fn apply_limit_locked(
        &self,
        process_id: u32,
        download_bytes_per_second: i64,
        upload_bytes_per_second: i64,
        key: Option<String>,
    ) {
        let download = download_bytes_per_second.max(0);
        let upload = upload_bytes_per_second.max(0);
        // Setting the same rate keeps the buckets; changing a rate carries any queued debt over
        // scaled to the new rate so packets already in PacketScheduler aren't overtaken.
        let mut buckets = self.inner.buckets.lock();
        let held = buckets.get(&process_id).and_then(|current| current.limit.clone());
        let budget = self.budget_for(&buckets, held.as_ref(), key.as_deref(), download, upload, false);
        match buckets.get(&process_id) {
            Some(current) => {
                let next = ProcessBuckets {
                    limit: budget,
                    quota: current.quota.clone(),
                    blocked: false,
                    priority: current.priority,
                    skips_pc_limit: current.skips_pc_limit,
                };
                buckets.insert(process_id, next);
            }
            None => {
                let mut entry = ProcessBuckets::none();
                entry.limit = budget;
                buckets.insert(process_id, entry);
            }
        }
    }

    /// The budget a process gets: the one it has when that's under the same key, else the one
    /// another process has under it, else a new one. The debt of the one the process had goes
    /// along either way, so joining or leaving a shared limit lets no burst out.
    fn budget_for(
        &self,
        buckets: &HashMap<u32, ProcessBuckets>,
        held: Option<&Arc<Budget>>,
        key: Option<&str>,
        download: i64,
        upload: i64,
        quota: bool,
    ) -> Option<Arc<Budget>> {
        let clock = &self.inner.clock_ms;
        let mut budget = held.filter(|budget| budget.key.as_deref() == key).cloned();
        if budget.is_none() {
            if let Some(key) = key {
                for other in buckets.values() {
                    let candidate = if quota { other.quota.as_ref() } else { other.limit.as_ref() };
                    if let Some(candidate) = candidate {
                        if candidate.key.as_deref() == Some(key) {
                            budget = Some(candidate.clone());
                            break;
                        }
                    }
                }
            }
        }
        let budget = match budget {
            Some(budget) => {
                {
                    let mut rates = budget.rates.lock();
                    if !rates.has(download, upload) {
                        let next = RuleRates {
                            download: keep_bucket(rates.download.as_ref(), download, clock),
                            upload: keep_bucket(rates.upload.as_ref(), upload, clock),
                        };
                        *rates = next;
                    }
                }
                if let Some(held) = held {
                    if !Arc::ptr_eq(held, &budget) {
                        let held_rates = held.rates.lock();
                        let joined = budget.rates.lock();
                        if let (Some(joined_bucket), Some(held_bucket)) =
                            (joined.download.as_ref(), held_rates.download.as_ref())
                        {
                            joined_bucket.wait_like(held_bucket);
                        }
                        if let (Some(joined_bucket), Some(held_bucket)) =
                            (joined.upload.as_ref(), held_rates.upload.as_ref())
                        {
                            joined_bucket.wait_like(held_bucket);
                        }
                    }
                }
                budget
            }
            None => {
                let (held_download, held_upload) = match held {
                    Some(budget) => {
                        let rates = budget.rates.lock();
                        (rates.download.clone(), rates.upload.clone())
                    }
                    None => (None, None),
                };
                Budget::new(
                    key.map(str::to_string),
                    RuleRates {
                        download: start_from(held_download.as_ref(), download, clock),
                        upload: start_from(held_upload.as_ref(), upload, clock),
                    },
                )
            }
        };
        // A limit with no rate either way is still an entry (priority-only), which existing
        // callers rely on. Its empty budget is kept like before.
        Some(budget)
    }

    pub fn block(&self, process_id: u32) {
        let _change = self.inner.change_lock.lock();
        let mut buckets = self.inner.buckets.lock();
        let (priority, skips) = buckets
            .get(&process_id)
            .map(|b| (b.priority, b.skips_pc_limit))
            .unwrap_or((TrafficPriority::Normal, false));
        buckets.insert(process_id, ProcessBuckets::block_all(priority, skips));
    }

    pub fn is_blocked(&self, process_id: u32) -> bool {
        self.inner
            .buckets
            .lock()
            .get(&process_id)
            .is_some_and(|b| b.blocked)
    }

    pub fn remove_limit(&self, process_id: u32) {
        let _change = self.inner.change_lock.lock();
        self.inner.buckets.lock().remove(&process_id);
        // An app's share stays: its other processes may be using it, and it goes once it's idle.
        if let Some(machine) = self.inner.machine.read().as_ref() {
            if let Some(shares) = &machine.download_shares {
                shares.remove(process_id as u64);
            }
            if let Some(shares) = &machine.upload_shares {
                shares.remove(process_id as u64);
            }
        }
    }

    /// Removes every app's limit. The whole-PC limit stays, and so do the shares of it of apps
    /// that had no entry here: dropping those lost their debt and let their next packets
    /// overtake the ones they had queued.
    pub fn remove_all(&self) {
        let ids: Vec<u32> = self.inner.buckets.lock().keys().copied().collect();
        for process_id in ids {
            self.remove_limit(process_id);
        }
        self.inner.rule_buckets.lock().clear();
        self.inner.flow_buckets.lock().clear();
    }

    pub fn has_limit(&self, process_id: u32) -> bool {
        self.inner.buckets.lock().contains_key(&process_id)
    }

    pub fn has_rate_limit(&self, process_id: u32) -> bool {
        let buckets = self.inner.buckets.lock();
        buckets
            .get(&process_id)
            .is_some_and(|b| b.has_rate(false) || b.has_rate(true))
    }

    /// Whether the process was given a limit with nothing to share it by, so it has the limit to
    /// itself.
    pub fn has_own_limit(&self, process_id: u32) -> bool {
        self.inner.buckets.lock().get(&process_id).is_some_and(|b| {
            b.limit.as_ref().is_some_and(|budget| budget.key.is_none())
        })
    }
}

impl RuleRates {
    fn clone_rates(&self) -> (i64, i64) {
        (
            self.download.as_ref().map_or(0, |b| b.refill_bytes_per_second()),
            self.upload.as_ref().map_or(0, |b| b.refill_bytes_per_second()),
        )
    }
}

impl Inner {
    fn priority_of(&self, process_id: u32) -> TrafficPriority {
        self.buckets
            .lock()
            .get(&process_id)
            .map(|b| b.priority)
            .unwrap_or(TrafficPriority::Normal)
    }
}

fn tighter(limit: i64, quota: i64) -> i64 {
    match (limit > 0, quota > 0) {
        (true, true) => limit.min(quota),
        (true, false) => limit,
        (false, true) => quota,
        (false, false) => 0,
    }
}

fn keep_bucket(bucket: Option<&Arc<TokenBucket>>, bytes_per_second: i64, clock: &ClockFn) -> Option<Arc<TokenBucket>> {
    if bytes_per_second <= 0 {
        return None;
    }
    match bucket {
        None => Some(Arc::new(TokenBucket::with_clock(bytes_per_second, clock.clone()))),
        Some(bucket) if bucket.refill_bytes_per_second() == bytes_per_second => Some(bucket.clone()),
        // `with_rate` refills, carries any debt over (scaled to the new rate when it changed)
        // and keeps the bucket's positive balance capped at the new capacity.
        Some(bucket) => Some(Arc::new(bucket.with_rate(bytes_per_second))),
    }
}

/// Like `keep_bucket`, but always a bucket of its own: the old one may still be another
/// process's.
fn start_from(bucket: Option<&Arc<TokenBucket>>, bytes_per_second: i64, clock: &ClockFn) -> Option<Arc<TokenBucket>> {
    if bytes_per_second <= 0 {
        return None;
    }
    match bucket {
        None => Some(Arc::new(TokenBucket::with_clock(bytes_per_second, clock.clone()))),
        Some(bucket) => Some(Arc::new(bucket.with_rate(bytes_per_second))),
    }
}

fn keep_shares(
    shares: Option<&Arc<FairShare>>,
    bytes_per_second: i64,
    clock: &ClockFn,
    weight_of: &WeightFn,
) -> Option<Arc<FairShare>> {
    if bytes_per_second <= 0 {
        return None;
    }
    match shares {
        None => Some(Arc::new(FairShare::new(bytes_per_second, clock.clone(), weight_of.clone()))),
        Some(shares) if shares.rate() == bytes_per_second => Some(shares.clone()),
        Some(shares) => Some(Arc::new(shares.with_rate(bytes_per_second))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI64, Ordering};

    fn fake_clock(start: i64) -> (ClockFn, Arc<AtomicI64>) {
        let now = Arc::new(AtomicI64::new(start));
        let clock_now = now.clone();
        (Arc::new(move || clock_now.load(Ordering::SeqCst)), now)
    }

    #[test]
    fn unlimited_process_always_passes() {
        let limiter = ProcessRateLimiter::new();
        assert!(limiter.try_consume(1, 1_000_000, true));
        assert_eq!(limiter.get_delay(1, 1_000_000, true), Duration::ZERO);
        assert!(limiter.try_reserve(1, 1_000_000, true, Duration::ZERO).is_some());
        assert!(!limiter.has_limit(1));
    }

    #[test]
    fn enforces_direction_limits_with_fifty_ms_burst() {
        let (clock, _now) = fake_clock(0);
        let limiter = ProcessRateLimiter::with_clock(clock);
        limiter.set_limit(7, 1000, 500);
        assert!(limiter.has_limit(7));
        assert!(limiter.has_rate_limit(7));
        assert_eq!(limiter.try_get_limit(7), Some((1000, 500)));
        // Capacity is max(rate/20, 3028) each way: a full packet burst passes both ways.
        assert!(limiter.try_consume(7, 3_000, false));
        assert!(limiter.try_consume(7, 3_000, true));
        assert!(!limiter.try_consume(7, 10_000, false));
        assert!(!limiter.try_consume(7, 10_000, true));
    }

    #[test]
    fn blocked_process_is_dropped_until_limit_replaces_block() {
        let limiter = ProcessRateLimiter::new();
        limiter.block(9);
        assert!(limiter.is_blocked(9));
        assert!(limiter.try_consume(9, 1, false) == false);
        assert!(limiter.try_reserve(9, 1, true, Duration::from_secs(1)).is_none());
        limiter.set_limit(9, 10_000, 0);
        assert!(!limiter.is_blocked(9));
        assert!(limiter.try_reserve(9, 100, false, Duration::from_secs(1)).is_some());
    }

    #[test]
    fn setting_a_new_rate_carries_debt_scaled_to_new_rate() {
        let (clock, _now) = fake_clock(0);
        let limiter = ProcessRateLimiter::with_clock(clock);
        limiter.set_limit(1, 100_000, 0); // capacity 5000
        // Burst the full 5 KB bucket, then go 2 KB into debt.
        assert!(limiter.try_reserve(1, 5_000, false, Duration::from_secs(2)).is_some());
        let d = limiter.try_reserve(1, 2_000, false, Duration::from_secs(2)).unwrap();
        assert!((d.as_secs_f64() - 0.02).abs() < 1e-6);
        limiter.set_limit(1, 50_000, 0);
        // Debt is scaled to 1 KB at 50 KB/s: the next packet waits ~0.02 s.
        let d = limiter.try_reserve(1, 1, false, Duration::from_secs(2)).unwrap();
        assert!((d.as_secs_f64() - 0.02002).abs() < 0.002);
    }

    #[test]
    fn priority_survives_block_and_rate_change_but_goes_with_limit() {
        let limiter = ProcessRateLimiter::new();
        limiter.set_priority(3, TrafficPriority::High);
        assert_eq!(limiter.priority_of(3), TrafficPriority::High);
        assert!(limiter.has_limit(3));
        assert!(!limiter.has_rate_limit(3));
        assert!(limiter.try_consume(3, 10_000_000, false));
        limiter.block(3);
        assert_eq!(limiter.priority_of(3), TrafficPriority::High);
        limiter.set_limit(3, 5000, 6000);
        assert_eq!(limiter.priority_of(3), TrafficPriority::High);
        limiter.remove_limit(3);
        assert_eq!(limiter.priority_of(3), TrafficPriority::Normal);
        assert!(!limiter.has_limit(3));
    }

    #[test]
    fn pc_limit_spreads_everything_over_one_budget() {
        let (clock, _now) = fake_clock(0);
        let limiter = ProcessRateLimiter::with_clock(clock);
        limiter.set_limit(1, 1_000_000, 0);
        limiter.set_limit(2, 1_000_000, 0);
        limiter.set_pc_limit(Some(WholePcLimit {
            download_bytes_per_second: 100_000,
            upload_bytes_per_second: 0,
            include_lan: false,
            follow_line: false,
        }));
        // Capacity of the shared bucket is 100 KB / 20 = 5000.
        let d1 = limiter.try_reserve_with_pc(1, 5_000, false, true, Duration::from_secs(2)).unwrap();
        assert_eq!(d1, Duration::ZERO);
        let d2 = limiter.try_reserve_with_pc(2, 2_500, false, true, Duration::from_secs(2)).unwrap();
        // 2.5 KB of debt at 100 KB/s = 25 ms.
        assert!((d2.as_secs_f64() - 0.025).abs() < 0.001);
        // Uploads aren't capped.
        let up = limiter.try_reserve_with_pc(1, 60_000, true, true, Duration::from_secs(2)).unwrap();
        assert_eq!(up, Duration::ZERO);
    }

    #[test]
    fn whole_pc_drop_refunds_the_app_bucket() {
        let (clock, _now) = fake_clock(0);
        let limiter = ProcessRateLimiter::with_clock(clock);
        limiter.set_limit(1, 500_000, 0); // app capacity 25_000
        limiter.set_pc_limit(Some(WholePcLimit {
            download_bytes_per_second: 50_000,
            upload_bytes_per_second: 0,
            include_lan: false,
            follow_line: false,
        })); // pc capacity 3028
        // Two 3000-byte packets fill the PC bucket (capacity 3028) and leave it in debt.
        assert!(limiter.try_reserve_with_pc(1, 3_000, false, true, Duration::from_secs(2)).is_some());
        let d = limiter.try_reserve_with_pc(1, 3_000, false, true, Duration::from_secs(2)).unwrap();
        assert!(d > Duration::from_millis(50));
        // The third is dropped by the whole-PC limit after the app bucket took its charge; the
        // app's charge must be given back.
        let dropped = limiter.try_reserve_with_pc(1, 2_000, false, true, Duration::from_millis(1));
        assert!(dropped.is_none());
        // App bucket: 25_000 capacity, 6_000 spent, the 2_000 charge refunded -> 19_000 fits at once.
        assert_eq!(
            limiter.try_reserve(1, 19_000, false, Duration::from_secs(2)),
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn remove_all_keeps_pc_limit_and_zero_both_ways_turns_it_off() {
        let limiter = ProcessRateLimiter::new();
        limiter.set_limit(1, 1000, 1000);
        limiter.set_pc_limit(Some(WholePcLimit {
            download_bytes_per_second: 1000,
            upload_bytes_per_second: 0,
            include_lan: false,
            follow_line: false,
        }));
        limiter.remove_all();
        assert!(!limiter.has_limit(1));
        assert!(limiter.pc_limit().is_some());
        limiter.set_pc_limit(Some(WholePcLimit::OFF));
        assert!(limiter.pc_limit().is_none());
    }

    #[test]
    fn whole_pc_only_charges_shared_limit() {
        let (clock, _now) = fake_clock(0);
        let limiter = ProcessRateLimiter::with_clock(clock);
        limiter.set_pc_limit(Some(WholePcLimit {
            download_bytes_per_second: 100_000,
            upload_bytes_per_second: 0,
            include_lan: false,
            follow_line: false,
        })); // capacity 5000
        assert_eq!(
            limiter.try_reserve_whole_pc(0, 5_000, false, Duration::from_secs(2)),
            Some(Duration::ZERO)
        );
        let d = limiter.try_reserve_whole_pc(0, 2_500, false, Duration::from_secs(2)).unwrap();
        assert!((d.as_secs_f64() - 0.025).abs() < 0.001);
        // No limit that way: never waits.
        assert_eq!(
            limiter.try_reserve_whole_pc(0, 100_000, true, Duration::ZERO),
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn header_bytes_are_charged_only_to_the_whole_pc_limit() {
        let (clock, _now) = fake_clock(0);
        let limiter = ProcessRateLimiter::with_clock(clock);
        limiter.set_limit(1, 1_000_000, 0); // app capacity 50_000
        limiter.set_pc_limit(Some(WholePcLimit {
            download_bytes_per_second: 100_000,
            upload_bytes_per_second: 0,
            include_lan: false,
            follow_line: false,
        })); // pc capacity 5000
        // 1460 payload + 68 bytes headers/frame = 1528 charged to PC, 1460 to app. The shared
        // bucket holds 5000, so three fit and the fourth goes 1112 bytes into debt (11.12 ms).
        for _ in 0..3 {
            let d = limiter.try_reserve_with_pc_headers(1, 1460, false, true, Duration::from_secs(2), 68).unwrap();
            assert_eq!(d, Duration::ZERO);
        }
        let d4 = limiter.try_reserve_with_pc_headers(1, 1460, false, true, Duration::from_secs(2), 68).unwrap();
        assert!((d4.as_secs_f64() - 1112.0 / 100_000.0).abs() < 1e-5);
        // App bucket has only 4*1460 spent: 50_000 - 4*1460 = 44_160 fits at once, not 44_159.
        assert_eq!(limiter.get_delay(1, 44_160, false), Duration::ZERO);
        assert!(limiter.get_delay(1, 44_161, false) > Duration::ZERO);
    }

    #[test]
    fn bare_acks_are_charged_up_to_three_quarters_without_waiting() {
        let (clock, _now) = fake_clock(0);
        let limiter = ProcessRateLimiter::with_clock(clock);
        limiter.set_pc_limit(Some(WholePcLimit {
            download_bytes_per_second: 0,
            upload_bytes_per_second: 10_000,
            include_lan: false,
            follow_line: false,
        })); // capacity 3028, unheld rate 7500 -> capacity max(7500/20,3028)=3028
        // The unheld bucket starts with 3028 bytes, so ACKs up to that pass.
        limiter.charge_whole_pc(1500, true);
        limiter.charge_whole_pc(1500, true);
        assert!(limiter.try_reserve_whole_pc(0, 100, true, Duration::from_millis(1)).is_some() ||
            limiter.try_reserve_whole_pc(0, 100, true, Duration::from_secs(1)).is_some());
        // Past the unheld budget, charge_whole_pc stops charging entirely instead of eating the
        // data's room.
        let before = limiter.get_delay(0, 100, true);
        limiter.charge_whole_pc(500, true);
        let after = limiter.get_delay(0, 100, true);
        assert_eq!(before, after);
    }

    #[test]
    fn processes_of_one_app_share_one_limit() {
        let (clock, _now) = fake_clock(0);
        let limiter = ProcessRateLimiter::with_clock(clock);
        limiter.set_app(1, Some("CHROME"));
        limiter.set_app(2, Some("CHROME"));
        assert_eq!(limiter.share_of(1), limiter.share_of(2));
        assert_ne!(limiter.share_of(1), 1);
        limiter.set_limit(1, 100_000, 0); // capacity 5000 shared
        limiter.set_limit(2, 100_000, 0);
        // Process 1 spends the shared 5000; process 2 immediately waits for more.
        assert_eq!(limiter.try_reserve(1, 5_000, false, Duration::from_secs(2)), Some(Duration::ZERO));
        let d = limiter.try_reserve(2, 2_500, false, Duration::from_secs(2)).unwrap();
        assert!((d.as_secs_f64() - 0.025).abs() < 0.001);
    }

    #[test]
    fn each_process_or_no_app_gets_its_own_limit() {
        let (clock, _now) = fake_clock(0);
        let limiter = ProcessRateLimiter::with_clock(clock);
        limiter.set_app(1, Some("JAVA"));
        limiter.set_app(2, Some("JAVA"));
        // Host programs are given no app by the caller, so each keeps its own limit.
        limiter.set_app(1, None);
        limiter.set_app(2, None);
        assert_eq!(limiter.share_of(1), 1);
        assert_eq!(limiter.share_of(2), 2);
        limiter.set_limit(1, 100_000, 0);
        limiter.set_limit(2, 100_000, 0);
        assert_eq!(limiter.try_reserve(1, 5_000, false, Duration::from_secs(2)), Some(Duration::ZERO));
        assert_eq!(limiter.try_reserve(2, 5_000, false, Duration::from_secs(2)), Some(Duration::ZERO));
        assert!(limiter.has_own_limit(1));
    }

    #[test]
    fn joining_a_shared_limit_brings_its_debt_along() {
        let (clock, _now) = fake_clock(0);
        let limiter = ProcessRateLimiter::with_clock(clock);
        limiter.set_app(1, Some("CHROME"));
        limiter.set_app(2, Some("CHROME"));
        limiter.set_limit(1, 100_000, 0);
        limiter.set_limit(2, 100_000, 0);
        // Process 1 alone fills the shared bucket and waits a bit.
        assert!(limiter.try_reserve(1, 5_000, false, Duration::from_secs(2)).is_some());
        assert!(limiter.try_reserve(1, 2_000, false, Duration::from_secs(2)).is_some());
        // Process 2 joins the app, moving its own fresh bucket under the shared one. Its own
        // fresh balance must not let it overtake process 1's queued packet.
        let d = limiter.try_reserve(2, 1, false, Duration::from_secs(2)).unwrap();
        assert!(d >= Duration::from_millis(19), "delay {:?}", d);
    }

    #[test]
    fn app_share_of_whole_pc_limit_is_shared_between_processes() {
        let (clock, now) = fake_clock(0);
        let limiter = ProcessRateLimiter::with_clock(clock);
        limiter.set_app(1, Some("CHROME"));
        limiter.set_app(2, Some("CHROME"));
        limiter.set_pc_limit(Some(WholePcLimit {
            download_bytes_per_second: 1000,
            upload_bytes_per_second: 0,
            include_lan: false,
            follow_line: false,
        }));
        assert_eq!(limiter.share_of(1), limiter.share_of(2));
        // Both processes of the app share one FairShare member, so with no other app they get
        // the whole limit rather than two members splitting it.
        for _ in 0..10 {
            let _ = limiter.try_reserve_whole_pc(1, 100, false, Duration::from_secs(2));
            let _ = limiter.try_reserve_whole_pc(2, 100, false, Duration::from_secs(2));
            now.fetch_add(100, Ordering::SeqCst);
        }
        let last_delay = limiter.try_reserve_whole_pc(1, 100, false, Duration::from_secs(2)).unwrap();
        assert!(last_delay < Duration::from_secs(1));
    }

    #[test]
    fn connection_filtered_rule_has_one_bucket_for_all_matches() {
        let (clock, _now) = fake_clock(0);
        let limiter = ProcessRateLimiter::with_clock(clock);
        let rule_id = Uuid::new_v4();
        limiter.set_rule_limit(rule_id, 100_000, 0);
        assert!(limiter.has_rule_rate_limit(rule_id, false));
        assert_eq!(
            limiter.try_reserve_rule(rule_id, 1, 5_000, false, false, Duration::from_secs(2), 0),
            Some(Duration::ZERO)
        );
        // Another process matched by the same rule shares its bucket and waits.
        let d = limiter
            .try_reserve_rule(rule_id, 2, 2_500, false, false, Duration::from_secs(2), 0)
            .unwrap();
        assert!((d.as_secs_f64() - 0.025).abs() < 0.001);
        limiter.set_rule_limit(rule_id, 0, 0);
        assert!(!limiter.has_rule_rate_limit(rule_id, false));
    }

    #[test]
    fn connection_limited_rule_gives_each_flow_its_own_bucket() {
        let (clock, _now) = fake_clock(0);
        let limiter = ProcessRateLimiter::with_clock(clock);
        let rule_id = Uuid::new_v4();
        limiter.set_rule_limit(rule_id, 100_000, 0);
        // Each flow starts with its own full burst, even after the other one used all of its own.
        assert_eq!(
            limiter.try_reserve_rule_flow(rule_id, 11, 1, 5_000, false, false, Duration::from_secs(2), 0),
            Some(Duration::ZERO)
        );
        assert_eq!(
            limiter.try_reserve_rule_flow(rule_id, 22, 1, 5_000, false, false, Duration::from_secs(2), 0),
            Some(Duration::ZERO)
        );
        let first = limiter
            .try_reserve_rule_flow(rule_id, 11, 1, 2_500, false, false, Duration::from_secs(2), 0)
            .unwrap();
        let second = limiter
            .try_reserve_rule_flow(rule_id, 22, 1, 2_500, false, false, Duration::from_secs(2), 0)
            .unwrap();
        assert!((first.as_secs_f64() - 0.025).abs() < 0.001, "first flow waits on its own debt");
        assert!((second.as_secs_f64() - 0.025).abs() < 0.001, "second flow waits on its own debt");
        // The same rule and flow in the other direction has its own bucket too.
        assert_eq!(
            limiter.try_reserve_rule_flow(rule_id, 11, 1, 5_000, true, false, Duration::from_secs(2), 0),
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn flow_buckets_clear_when_the_rule_rate_changes_or_is_removed() {
        let (clock, _now) = fake_clock(0);
        let limiter = ProcessRateLimiter::with_clock(clock);
        let rule_id = Uuid::new_v4();
        limiter.set_rule_limit(rule_id, 100_000, 0);
        assert_eq!(
            limiter.try_reserve_rule_flow(rule_id, 7, 1, 5_000, false, false, Duration::from_secs(2), 0),
            Some(Duration::ZERO)
        );
        // Setting the same rate keeps the flow's debt.
        limiter.set_rule_limit(rule_id, 100_000, 0);
        let kept = limiter
            .try_reserve_rule_flow(rule_id, 7, 1, 2_500, false, false, Duration::from_secs(2), 0)
            .unwrap();
        assert!((kept.as_secs_f64() - 0.025).abs() < 0.001);
        // A new rate starts the connection with a fresh bucket at that rate.
        limiter.set_rule_limit(rule_id, 200_000, 0);
        assert_eq!(
            limiter.try_reserve_rule_flow(rule_id, 7, 1, 5_000, false, false, Duration::from_secs(2), 0),
            Some(Duration::ZERO)
        );
        // Removing the rule drops its flow buckets.
        limiter.set_rule_limit(rule_id, 0, 0);
        assert!(limiter.inner.flow_buckets.lock().is_empty());
    }

    #[test]
    fn flow_rule_keeps_quota_throttle_in_force() {
        let (clock, _now) = fake_clock(0);
        let limiter = ProcessRateLimiter::with_clock(clock);
        let rule_id = Uuid::new_v4();
        limiter.set_rule_limit(rule_id, 1_000_000, 0);
        limiter.set_quota_throttle(1, 100_000);
        assert_eq!(
            limiter.try_reserve_rule_flow(rule_id, 5, 1, 5_000, false, false, Duration::from_secs(2), 0),
            Some(Duration::ZERO)
        );
        // The flow bucket has plenty left, but the used-up quota's shared throttle still waits.
        let d = limiter
            .try_reserve_rule_flow(rule_id, 5, 1, 2_500, false, false, Duration::from_secs(2), 0)
            .unwrap();
        assert!((d.as_secs_f64() - 0.025).abs() < 0.001);
        // Even a fresh flow's own bucket waits for the exhausted shared quota throttle.
        let other_flow = limiter
            .try_reserve_rule_flow(rule_id, 6, 1, 5_000, false, false, Duration::from_secs(2), 0)
            .unwrap();
        assert!(other_flow >= Duration::from_millis(50), "waits on quota, got {other_flow:?}");
    }

    #[test]
    fn idle_flow_buckets_are_swept_and_the_table_is_capped() {
        let (clock, now) = fake_clock(0);
        let limiter = ProcessRateLimiter::with_clock(clock);
        let rule_id = Uuid::new_v4();
        limiter.set_rule_limit(rule_id, 100_000, 0);
        assert_eq!(
            limiter.try_reserve_rule_flow(rule_id, 1, 1, 100, false, false, Duration::from_secs(2), 0),
            Some(Duration::ZERO)
        );
        now.fetch_add(FLOW_BUCKET_IDLE_MS + 1, Ordering::SeqCst);
        // Crossing the sweep threshold drops the idle flow's bucket.
        for flow in 2..=(FLOW_BUCKET_SWEEP_AT as i64 + 2) {
            let _ = limiter.try_reserve_rule_flow(rule_id, flow, 1, 100, false, false, Duration::from_secs(2), 0);
        }
        assert!(!limiter
            .inner
            .flow_buckets
            .lock()
            .contains_key(&FlowBucketKey { rule_id, flow: 1 }));
        // Past the hard cap, buckets are evicted down to the cap.
        for flow in 100_000..(100_000 + MAX_FLOW_BUCKETS as i64 + 10) {
            let _ = limiter.try_reserve_rule_flow(rule_id, flow, 1, 100, false, false, Duration::from_secs(2), 0);
            assert!(limiter.inner.flow_buckets.lock().len() <= MAX_FLOW_BUCKETS);
        }
    }

    #[test]
    fn quota_throttle_caps_both_directions_and_shares_when_asked() {
        let (clock, _now) = fake_clock(0);
        let limiter = ProcessRateLimiter::with_clock(clock);
        limiter.set_quota_throttle(1, 100_000);
        assert!(limiter.has_quota_throttle(1));
        assert_eq!(limiter.try_get_limit(1), Some((100_000, 100_000)));
        assert_eq!(limiter.try_reserve(1, 5_000, false, Duration::from_secs(2)), Some(Duration::ZERO));
        assert_eq!(limiter.try_reserve(1, 5_000, true, Duration::from_secs(2)), Some(Duration::ZERO));
        let d = limiter.try_reserve(1, 2_500, true, Duration::from_secs(2)).unwrap();
        assert!((d.as_secs_f64() - 0.025).abs() < 0.001);
        limiter.set_quota_throttle(1, 0);
        assert!(!limiter.has_quota_throttle(1));

        limiter.set_quota_throttle_shared(1, 50_000, Some("cap"));
        limiter.set_quota_throttle_shared(2, 50_000, Some("cap"));
        assert_eq!(limiter.try_reserve(1, 3_028, false, Duration::from_secs(2)), Some(Duration::ZERO));
        let d = limiter.try_reserve(2, 1_514, false, Duration::from_secs(2)).unwrap();
        assert!(d > Duration::from_millis(20));
    }

    #[test]
    fn skips_pc_limit_survives_rate_changes_and_block() {
        let limiter = ProcessRateLimiter::new();
        limiter.set_skips_pc_limit(5, true);
        assert!(limiter.skips_pc_limit(5));
        limiter.set_limit(5, 10_000, 10_000);
        assert!(limiter.skips_pc_limit(5));
        limiter.block(5);
        assert!(limiter.skips_pc_limit(5));
        limiter.remove_limit(5);
        assert!(!limiter.skips_pc_limit(5));
    }

    #[test]
    fn host_program_helpers_are_reexported() {
        assert!(HostPrograms::contains("python3.12", None));
    }
}
