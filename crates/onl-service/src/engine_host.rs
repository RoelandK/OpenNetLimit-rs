//! The service's engine host: wires the packet engine to the service's storage, IPC and REST
//! front ends and implements [`ServiceBackend`]. This is the Rust counterpart of the C#
//! `EngineWorker` + `PeriodicMaintenanceRunner` + `EngineLifecycleController` (I/O half).

use crate::api::{
    ApiKeyError, ApiKeyList, ApiKeySettings, RestApiOptions, RestApiRouter, RestApiServer, RestApiServerHandle,
};
use crate::backend::{BackendError, ServiceBackend};
use crate::control::{ControlPlaneState, EnginePauseState};
use crate::driver_health;
use crate::geo::{FreeIpApiGeoIpResolver, GeoIpOptions, IGeoIpResolver};
use crate::ipc::{PipeServer, PipeServerHandle};
use crate::logging;
use crate::plugins::{PluginManager, PluginOptions};
use crate::security::{
    IProcessVerifier, VirusTotalKeyError, VirusTotalKeySettings, VirusTotalOptions,
    VirusTotalVerifier,
};
use crate::storage::{
    ProcessTotalEntry, SetupBackup, StateFileStore, TrafficStatEntry, TrafficStatsDb,
};
use crate::backend::{build_profiles_snapshot, find_profile};
use crate::sys_admin;
use onl_core::ipc::DiagnosticInfo;
use onl_core::models::{
    AskAnswer, AskChoice, AskStatus, AutoPauseConfig, BandwidthAlertEvent, BandwidthAlertRule,
    BandwidthRule, ConnectionEventRecord, ConnectionFlowRecord, ConnectionHistoryEvent,
    ConnectionHistoryQuery, GeoIpInfo, HistoryRetention, HistoryRetentionChange,
    HistoryRetentionStatus, HostHistoryQuery, HostUsageEntry, IpNameEntry, IpNamesFile,
    IpNamesStatus, KnownApp, KnownAppsFile, LatencyBucket, LatencySummary, MeteredNetworks,
    NetworkState, NewAppAlertsStatus, NewAppEvent, OpenConnection, PcLimitSuggestion,
    ProcessTrafficInfo, ProcessVerificationInfo, ProfileChoice, ProfileChooser, ProfileTriggers,
    ProfilesSnapshot, ProfilesState, QualitySettings, QualitySettingsChange, QualityStatus,
    RestoreResult, SpeedTestResult, TrafficSnapshot, UrlLogEntry, UrlLogQuery, UrlLogSettings,
    UrlLogSettingsChange, UrlLogStatus, WholePcLimit, WholePcLimitChange, MAX_IP_NAME_CHARS,
    MAX_IP_NAMES, ip_from_endpoint, normalize_ip_name_ip, normalize_ip_name_label,
};
use onl_engine::interception::cancel_token::CancelToken;
use onl_engine::interception::driver_signature::DriverSignatureStatus;
use onl_engine::interception::windivert_interceptor::{StartError, WinDivertInterceptor};
use onl_engine::interception::FlowTracker;
use onl_engine::monitoring::{
    process_token, AuthenticodeSignerCache, AutoPauseDecision, AutoPauseWatcher, ConnectionLogEntry,
    DnsResolver, EtwDnsWatcher, NetworkWatcher, PingTargetState, ServiceHosts, ServiceHostsSource,
    TrafficMonitor, TrafficUsageSource,
};
use onl_engine::rate_limiting::{LineFollower, ProcessRateLimiter};
use onl_engine::rules::{
    periods_started_since, AskGate, AskRules, BandwidthAlertTracker, QuotaState, QuotaTracker,
    RuleEngine, RuleReconciler,
};
use parking_lot::{Mutex, RwLock};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use uuid::Uuid;

const ADMIN_REQUIRED_MESSAGE: &str =
    "The service isn't running as administrator, so it didn't load your rules and can't save changes to them.";
const STATS_INTERVAL: Duration = Duration::from_secs(10);
const CONNECTION_RATE_INTERVAL: Duration = Duration::from_secs(1);
const CONNECTION_EVENT_FLUSH_INTERVAL: Duration = Duration::from_millis(500);
const FLOW_HISTORY_INTERVAL: Duration = Duration::from_secs(10);
const REVERSE_DNS_PRUNE_INTERVAL: Duration = Duration::from_secs(300);
const MAX_PENDING_CONNECTION_EVENTS: usize = 5_000;
const MAX_PENDING_URL_EVENTS: usize = 5_000;
const ALERT_INTERVAL: Duration = Duration::from_secs(5);
const FLOW_PURGE_INTERVAL: Duration = Duration::from_secs(300);
const QUOTA_RESET_CHECK_INTERVAL: Duration = Duration::from_secs(60);
const SCHEDULE_TICK_INTERVAL: Duration = Duration::from_millis(250);
const SERVICE_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
const STATS_PURGE_INITIAL_DELAY: Duration = Duration::from_secs(3600);
const STATS_PURGE_INTERVAL: Duration = Duration::from_secs(86_400);
const STAY_PAUSED_RETRY_EVERY_MS: i64 = 30_000;
const PROGRAM_WATCH_INTERVAL: Duration = Duration::from_secs(2);

pub struct EngineHost {
    // Engine components
    pub rule_engine: Arc<RuleEngine>,
    rate_limiter: ProcessRateLimiter,
    flows: Arc<FlowTracker>,
    service_hosts: Arc<ServiceHosts>,
    traffic_monitor: Arc<TrafficMonitor>,
    ask_gate: Arc<AskGate>,
    quota_tracker: Arc<QuotaTracker>,
    alert_tracker: Arc<BandwidthAlertTracker>,
    reconciler: Arc<RuleReconciler>,
    network: Arc<NetworkWatcher>,
    interceptor: WinDivertInterceptor,
    etw_dns: EtwDnsWatcher,
    line_follower: LineFollower,
    // Service components
    control_plane: Arc<ControlPlaneState>,
    state_store: Arc<StateFileStore>,
    stats: Mutex<Option<Arc<TrafficStatsDb>>>,
    /// Connection decisions waiting for the maintenance loop to write them to SQLite.
    pending_connection_events: Arc<Mutex<Vec<ConnectionEventRecord>>>,
    /// Advanced mode URL observations waiting for the maintenance loop to write them to SQLite.
    pending_url_events: Arc<Mutex<VecDeque<UrlLogEntry>>>,
    url_logging: RwLock<bool>,
    /// Reverse-DNS names for flows whose remote address had no observed domain.
    reverse_dns: Arc<DnsResolver>,
    reverse_dns_queue: Mutex<Option<std::sync::mpsc::SyncSender<IpAddr>>>,
    /// Connection quality settings, shared ping target and live latency summary.
    quality: RwLock<QualitySettings>,
    ping_target: Arc<PingTargetState>,
    latency_summary: Mutex<LatencySummary>,
    latency_thread_started: AtomicBool,
    speed_test_running: Arc<AtomicBool>,
    speed_test_latest: Arc<Mutex<Option<SpeedTestResult>>>,
    /// Apps already seen online, the first-run seeding flag, and the informational alerts.
    known_apps: Mutex<HashMap<String, KnownApp>>,
    new_apps_seeded: AtomicBool,
    new_app_events: Mutex<VecDeque<NewAppEvent>>,
    new_app_alerts: RwLock<bool>,
    /// Friendly names for IPv4/IPv6 addresses (`ip-names.json`).
    ip_names: RwLock<BTreeMap<String, String>>,
    plugin_manager: Arc<PluginManager>,
    verifier: Arc<VirusTotalVerifier>,
    virus_total_options: VirusTotalOptions,
    virus_total_keys: Arc<VirusTotalKeySettings>,
    geoip: Arc<FreeIpApiGeoIpResolver>,
    api_keys: Arc<ApiKeySettings>,
    auto_pause_watcher: Arc<AutoPauseWatcher>,
    rest_options: RestApiOptions,
    data_dir: PathBuf,
    // Lifecycle state
    started_at: chrono::DateTime<chrono::Utc>,
    state_loaded: AtomicBool,
    prerequisites_met: bool,
    paused: AtomicBool,
    stay_paused: AtomicBool,
    auto_paused_by_process: RwLock<Option<String>>,
    engine_started: AtomicBool,
    changing_driver: AtomicBool,
    engine_error: Mutex<Option<String>>,
    driver_loaded_reason: Mutex<Option<String>>,
    driver_signature: Mutex<DriverSignatureStatus>,
    pc_limit: RwLock<WholePcLimit>,
    history_retention: RwLock<HistoryRetention>,
    last_cleanup_at: Mutex<Option<chrono::DateTime<chrono::Utc>>>,
    next_cleanup_at: Mutex<Option<chrono::DateTime<chrono::Utc>>>,
    profiles: RwLock<ProfilesState>,
    profile_choice: RwLock<ProfileChoice>,
    profiles_lock: Mutex<()>,
    metered_networks: RwLock<MeteredNetworks>,
    /// Connections the API asked to close; hidden from the open list until the engine drops them.
    closed_connections: Mutex<Vec<OpenConnection>>,
    ask_answer_lock: Mutex<()>,
    /// Serializes pause/resume and the other driver transitions, like the C# engine gate.
    engine_gate: Mutex<()>,
    /// Tick count (monotonic ms) of the last attempt to clear a stay-paused marker a resume
    /// couldn't remove; -1 before the first try.
    last_stay_paused_retry_ms: AtomicI64,
    /// Tests can point the pipe server at a pipe of their own instead of `OpenNetLimit`.
    pipe_name: Mutex<Option<String>>,
    stop: AtomicBool,
    maintenance: Mutex<Option<JoinHandle<()>>>,
    pipe_handle: Mutex<Option<PipeServerHandle>>,
    rest_handle: Mutex<Option<RestApiServerHandle>>,
    last_quota_reset_day: Mutex<chrono::NaiveDate>,
}

impl EngineHost {
    /// The service host: checks for administrator rights itself, as the original does.
    pub fn new(data_dir: PathBuf) -> Arc<Self> {
        Self::with_admin(data_dir, sys_admin::is_running_as_admin())
    }

    /// Constructs the host with an explicit administrator check and REST options (tests).
    pub fn with_admin(data_dir: PathBuf, is_admin: bool) -> Arc<Self> {
        Self::with_admin_and_options(data_dir, is_admin, RestApiOptions::from_environment())
    }

    /// Constructs the host with explicit administrator check and REST options. Both
    /// `ApiKeySettings` and the REST router/server share the given options, so API key changes
    /// take effect on requests immediately.
    pub fn with_admin_and_options(
        data_dir: PathBuf,
        is_admin: bool,
        rest_options: RestApiOptions,
    ) -> Arc<Self> {
        let signer_cache = AuthenticodeSignerCache::new();
        let publisher_resolver = signer_cache.cached_resolver();
        let publisher_unchecked = signer_cache.unchecked_checker();
        BandwidthRule::set_default_publisher_resolver(Some(publisher_resolver.clone()));
        let rule_engine = Arc::new(RuleEngine::new());
        rule_engine.set_publisher_resolver(Some(publisher_resolver.clone()));
        rule_engine.set_publisher_unchecked(Some(publisher_unchecked));
        let rate_limiter = ProcessRateLimiter::new();
        let flows = Arc::new(FlowTracker::new());
        let service_hosts = Arc::new(ServiceHosts::new());
        let network = NetworkWatcher::new();
        let traffic_monitor = TrafficMonitor::for_service(
            rate_limiter.clone(),
            Some(service_hosts.clone() as Arc<dyn ServiceHostsSource>),
            Some(flows.clone()),
            Some(rule_engine.clone()),
        );
        let exe_folder = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|p| p.to_path_buf()))
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("."));
        let ask_gate = AskGate::for_service_with_publisher(&flows, &exe_folder, publisher_resolver);
        let quota_tracker = Arc::new(QuotaTracker::new(
            rule_engine.clone(),
            traffic_monitor.clone() as Arc<dyn TrafficUsageSource>,
        ));
        let alert_tracker = Arc::new(BandwidthAlertTracker::new(
            traffic_monitor.clone() as Arc<dyn TrafficUsageSource>,
        ));
        let reconciler = RuleReconciler::new(
            rule_engine.clone(),
            rate_limiter.clone(),
            flows.clone(),
            Some(quota_tracker.clone()),
            Some(service_hosts.clone() as Arc<dyn ServiceHostsSource>),
            Some(Arc::new(process_token::check_cached)),
        );
        // Rules that include the programs a program starts cover the family's processes too.
        if let Some(families) = traffic_monitor.families() {
            reconciler.set_families(families);
        }
        // A background signature check can discover a publisher rule now matches; re-reconcile.
        {
            let rule_engine_for_callback = Arc::downgrade(&rule_engine);
            let reconciler_for_callback = Arc::downgrade(&reconciler);
            signer_cache.subscribe_publisher_verified(Arc::new(move |_path, _publisher| {
                let (Some(rule_engine), Some(reconciler)) = (
                    rule_engine_for_callback.upgrade(),
                    reconciler_for_callback.upgrade(),
                ) else {
                    return;
                };
                if !rule_engine
                    .get_all_rules()
                    .iter()
                    .any(|rule| rule.enabled && rule.publisher_filter.as_deref().is_some_and(|p| !p.trim().is_empty()))
                {
                    return;
                }
                if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| reconciler.reconcile())).is_err() {
                    eprintln!("Rule reconciliation after Authenticode verification failed");
                }
            }));
        }
        let geoip = Arc::new(FreeIpApiGeoIpResolver::new(GeoIpOptions::from_env()));
        let geoip_for_lookup = geoip.clone();
        let country_lookup = Arc::new(move |ip: IpAddr| {
            geoip_for_lookup
                .get_cached(ip)
                .and_then(|info| info.country_code)
        });
        let interceptor = WinDivertInterceptor::for_service(
            flows.clone(),
            rate_limiter.clone(),
            rule_engine.clone(),
            traffic_monitor.clone(),
            service_hosts.clone() as Arc<dyn ServiceHostsSource>,
            Some(ask_gate.clone()),
            Some(country_lookup),
        );
        let pending_connection_events: Arc<Mutex<Vec<ConnectionEventRecord>>> = Arc::new(Mutex::new(Vec::new()));
        {
            let pending = pending_connection_events.clone();
            interceptor.connection_log().on_entry(Arc::new(move |entry| {
                let record = ConnectionEventRecord {
                    timestamp: entry.timestamp,
                    process_id: entry.process_id,
                    process_name: entry.process_name.clone(),
                    action: entry.action.clone(),
                    protocol: entry.protocol.clone(),
                    local_endpoint: entry.local_endpoint.clone(),
                    remote_endpoint: entry.remote_endpoint.clone(),
                    remote_domain: entry.remote_domain.clone(),
                    rule_name: entry.rule_name.clone(),
                };
                let mut queue = pending.lock();
                if queue.len() >= MAX_PENDING_CONNECTION_EVENTS {
                    queue.remove(0);
                }
                queue.push(record);
            }));
        }
        let url_log_settings = load_url_log_settings(&data_dir.join("advanced.json"));
        interceptor.url_capture().set_enabled(url_log_settings.url_logging);
        let pending_url_events: Arc<Mutex<VecDeque<UrlLogEntry>>> = Arc::new(Mutex::new(VecDeque::new()));
        {
            let pending = pending_url_events.clone();
            interceptor.url_capture().on_entry(Arc::new(move |entry| {
                let mut queue = pending.lock();
                if queue.len() >= MAX_PENDING_URL_EVENTS {
                    queue.pop_front();
                }
                queue.push_back(entry);
            }));
        }
        let etw_dns = EtwDnsWatcher::new(interceptor.shared_dns_cache());
        let quality = load_quality_settings(&data_dir.join("quality.json"));
        let ping_target = Arc::new(PingTargetState::new());
        ping_target.apply_settings(&quality);
        let (known_apps, new_apps_seeded) = load_known_apps(&data_dir.join("known-apps.json"));
        let new_app_alerts = load_new_app_alerts(&data_dir.join("notifications.json"));
        let ip_names = load_ip_names(&data_dir.join("ip-names.json"));
        let line_follower = LineFollower::new(rate_limiter.clone(), traffic_monitor.clone(), {
            let interceptor = interceptor.clone();
            move || interceptor.is_running()
        }, ping_target.clone());
        let api_keys = Arc::new(ApiKeySettings::new(rest_options.clone()));
        let control_plane = Arc::new(ControlPlaneState::new());
        control_plane.set_api_keys(api_keys.clone());
        let state_store = Arc::new(StateFileStore::new(&data_dir, control_plane.clone()));
        let plugin_manager = Arc::new(PluginManager::new(PluginOptions::from_env()));
        let virus_total_options = VirusTotalOptions::from_env();
        let verifier = Arc::new(VirusTotalVerifier::new(virus_total_options.clone()));
        let virus_total_keys = Arc::new(VirusTotalKeySettings::new(virus_total_options.clone()));
        let auto_pause_watcher = Arc::new(AutoPauseWatcher::new());
        let today = chrono::Local::now().date_naive();

        let host = Arc::new(Self {
            rule_engine,
            rate_limiter,
            flows,
            service_hosts,
            traffic_monitor,
            ask_gate,
            quota_tracker,
            alert_tracker,
            reconciler,
            network,
            interceptor,
            etw_dns,
            line_follower,
            control_plane,
            state_store,
            stats: Mutex::new(None),
            pending_connection_events,
            pending_url_events,
            url_logging: RwLock::new(url_log_settings.url_logging),
            reverse_dns: Arc::new(DnsResolver::new()),
            reverse_dns_queue: Mutex::new(None),
            quality: RwLock::new(quality),
            ping_target: ping_target.clone(),
            latency_summary: Mutex::new(LatencySummary::default()),
            latency_thread_started: AtomicBool::new(false),
            speed_test_running: Arc::new(AtomicBool::new(false)),
            speed_test_latest: Arc::new(Mutex::new(None)),
            known_apps: Mutex::new(known_apps),
            new_apps_seeded: AtomicBool::new(new_apps_seeded),
            new_app_events: Mutex::new(VecDeque::new()),
            new_app_alerts: RwLock::new(new_app_alerts),
            ip_names: RwLock::new(ip_names),
            plugin_manager,
            verifier,
            virus_total_options,
            virus_total_keys,
            geoip,
            api_keys,
            auto_pause_watcher,
            rest_options,
            data_dir,
            started_at: chrono::Utc::now(),
            state_loaded: AtomicBool::new(false),
            prerequisites_met: is_admin,
            paused: AtomicBool::new(false),
            stay_paused: AtomicBool::new(false),
            auto_paused_by_process: RwLock::new(None),
            engine_started: AtomicBool::new(false),
            changing_driver: AtomicBool::new(false),
            engine_error: Mutex::new(None),
            driver_loaded_reason: Mutex::new(None),
            driver_signature: Mutex::new(DriverSignatureStatus::default()),
            pc_limit: RwLock::new(WholePcLimit::OFF),
            history_retention: RwLock::new(HistoryRetention::DEFAULT),
            last_cleanup_at: Mutex::new(None),
            next_cleanup_at: Mutex::new(None),
            profiles: RwLock::new(ProfilesState::default()),
            profile_choice: RwLock::new(ProfileChoice::new(ProfileChooser::Nothing)),
            profiles_lock: Mutex::new(()),
            metered_networks: RwLock::new(MeteredNetworks::default()),
            closed_connections: Mutex::new(Vec::new()),
            ask_answer_lock: Mutex::new(()),
            engine_gate: Mutex::new(()),
            last_stay_paused_retry_ms: AtomicI64::new(-1),
            pipe_name: Mutex::new(None),
            stop: AtomicBool::new(false),
            maintenance: Mutex::new(None),
            pipe_handle: Mutex::new(None),
            rest_handle: Mutex::new(None),
            last_quota_reset_day: Mutex::new(today),
        });
        host.install_callbacks();
        host.install_control_plane_callbacks();
        host
    }

    /// Registers the same control-plane callbacks C# `EngineWorker.StartAsync` installs, so
    /// anything holding `ControlPlaneState` sees live diagnostics, limits and Ask/connection
    /// state. The closures keep a weak reference to avoid a cycle through `control_plane`.
    fn install_control_plane_callbacks(self: &Arc<Self>) {
        self.control_plane.set_quota_tracker(self.quota_tracker.clone());
        {
            let weak = Arc::downgrade(self);
            self.control_plane.set_diagnostic_provider(Arc::new(move || {
                weak.upgrade()
                    .map(|host| host.diagnostics())
                    .unwrap_or_else(DiagnosticInfo::new)
            }));
        }
        {
            let weak = Arc::downgrade(self);
            self.control_plane.set_connection_log_provider(Arc::new(move || {
                weak.upgrade()
                    .map(|host| host.interceptor.get_recent_connection_log(100))
                    .unwrap_or_default()
            }));
        }
        {
            let weak = Arc::downgrade(self);
            self.control_plane.set_pause_handler(Arc::new(move |stay_paused| {
                match weak.upgrade() {
                    Some(host) => host.pause_engine(stay_paused),
                    None => Err(BackendError::unavailable("engine control unavailable")),
                }
            }));
        }
        {
            let weak = Arc::downgrade(self);
            self.control_plane.set_resume_handler(Arc::new(move || match weak.upgrade() {
                Some(host) => host.resume_engine(),
                None => Err(BackendError::unavailable("engine control unavailable")),
            }));
        }
        {
            let weak = Arc::downgrade(self);
            self.control_plane.set_pc_limit_provider(Arc::new(move || {
                weak.upgrade()
                    .map(|host| host.pc_limit())
                    .unwrap_or(WholePcLimit::OFF)
            }));
        }
        {
            let weak = Arc::downgrade(self);
            self.control_plane.set_pc_limit_handler(Arc::new(move |limit| {
                match weak.upgrade() {
                    Some(host) => host.set_pc_limit(limit),
                    None => Err(BackendError::unavailable("engine control unavailable")),
                }
            }));
        }
        {
            let weak = Arc::downgrade(self);
            self.control_plane
                .set_pc_limit_change_handler(Arc::new(move |change| match weak.upgrade() {
                    Some(host) => host.change_pc_limit(change),
                    None => Err(BackendError::unavailable("engine control unavailable")),
                }));
        }
        {
            let weak = Arc::downgrade(self);
            self.control_plane
                .set_open_connections_provider(Arc::new(move |process_id| {
                    weak.upgrade()
                        .map(|host| host.open_connections(process_id))
                        .unwrap_or_default()
                }));
        }
        {
            let weak = Arc::downgrade(self);
            self.control_plane.set_ask_status_provider(Arc::new(move || {
                weak.upgrade()
                    .map(|host| host.ask_status())
                    .unwrap_or_default()
            }));
        }
        {
            let weak = Arc::downgrade(self);
            self.control_plane.set_ask_mode_handler(Arc::new(move |enabled| {
                match weak.upgrade() {
                    Some(host) => host.set_ask_mode(enabled),
                    None => Err(BackendError::unavailable("engine control unavailable")),
                }
            }));
        }
        {
            let weak = Arc::downgrade(self);
            self.control_plane
                .set_ask_answer_handler(Arc::new(move |answer| match weak.upgrade() {
                    Some(host) => host.answer_ask(answer),
                    None => Err(BackendError::unavailable("engine control unavailable")),
                }));
        }
    }

    fn install_callbacks(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        self.rule_engine.subscribe_rules_changed(Arc::new(move || {
            if let Some(host) = weak.upgrade() {
                host.on_rules_changed();
            }
        }));
        let weak = Arc::downgrade(self);
        self.alert_tracker.on_rules_changed(Arc::new(move || {
            if let Some(host) = weak.upgrade() {
                host.save_alerts(false);
            }
        }));
        let weak = Arc::downgrade(self);
        self.quota_tracker.on_quota_warning(Arc::new(move |name, state| {
            if let Some(host) = weak.upgrade() {
                logging::warn(format!("Quota warning for {name}: {}% used", state.percent_used()));
                host.dispatch_plugin_event("quota.warning", Some(state));
            }
        }));
        let weak = Arc::downgrade(self);
        self.quota_tracker.on_quota_exceeded(Arc::new(move |name, state| {
            if let Some(host) = weak.upgrade() {
                logging::warn(format!("Quota exceeded for {name}: {}/{} bytes", state.used_bytes, state.limit_bytes));
                host.dispatch_plugin_event("quota.exceeded", Some(state));
            }
        }));
        let weak = Arc::downgrade(self);
        self.alert_tracker.on_alert(Arc::new(move |alert: &BandwidthAlertEvent| {
            if let Some(host) = weak.upgrade() {
                logging::warn(format!("Bandwidth alert: {}", alert.message));
                host.dispatch_plugin_event("alert.triggered", Some(alert));
            }
        }));
        let weak = Arc::downgrade(self);
        self.service_hosts.subscribe_changed(Arc::new(move || {
            if let Some(host) = weak.upgrade() {
                host.reconciler.reconcile_after_rule_change();
                host.save_quotas(true);
            }
        }));
        let weak = Arc::downgrade(self);
        self.network.subscribe_changed(Arc::new(move || {
            if let Some(host) = weak.upgrade() {
                host.on_network_changed();
            }
        }));
    }

    fn dispatch_plugin_event<T: serde::Serialize>(&self, event_type: &str, payload: Option<&T>) {
        if !self.plugin_manager.options().enabled {
            return;
        }
        let value = payload.and_then(|p| serde_json::to_value(p).ok());
        let manager = self.plugin_manager.clone();
        let event_type = event_type.to_string();
        std::thread::spawn(move || manager.dispatch(&event_type, value.as_ref()));
    }

    fn on_rules_changed(&self) {
        self.reconciler.reconcile_after_rule_change();
        self.save_quotas(false);
        self.save_rules(false);
    }

    /// The network as Windows reports it, metered as well when the user said it is.
    fn applied_network(&self) -> Option<NetworkState> {
        self.metered_networks
            .read()
            .apply_to(self.network.current())
    }

    fn on_network_changed(&self) {
        let network;
        {
            let _profile_guard = self.profiles_lock.lock();
            // Read with the lock held, so of two changes at once the later one stays.
            network = self.applied_network();
            self.rule_engine.set_network(network.clone());
            self.apply_profile_locked();
        }
        let metered = network.as_ref().is_some_and(|n| n.metered);
        // "Also ask on metered connections" follows the connection's metered flag (1.3.1).
        self.ask_gate.set_metered(metered);
        logging::info(format!(
            "The network changed: {} connected, metered {}, set by the user {}",
            network.as_ref().map_or(0, |n| n.network_names.len()),
            metered,
            network
                .as_ref()
                .is_some_and(|n| n.metered_by_user.is_some())
        ));
        self.reconciler.reconcile_after_rule_change();
        self.save_quotas(true);
    }

    /// Puts the profile in force that a running program or a connected network switches to, or the
    /// one last picked when none does, and the whole-PC limit that goes with it. Call it with
    /// `profiles_lock` held, then reconcile when it says the profile changed.
    fn apply_profile_locked(&self) -> bool {
        let profiles = self.profiles.read().clone();
        let triggered = profiles.find_triggered(
            || self.auto_pause_watcher.get_running_programs(),
            self.rule_engine.network().as_ref(),
        );
        *self.profile_choice.write() = triggered
            .as_ref()
            .map(|(_, choice)| choice.clone())
            .unwrap_or_else(|| {
                ProfileChoice::new(if profiles.is_automatic() {
                    ProfileChooser::Nothing
                } else {
                    ProfileChooser::Hand
                })
            });
        let profile = triggered
            .map(|(profile, _)| profile)
            .unwrap_or_else(|| profiles.active_profile.clone());
        let pc_limit = profiles
            .pc_limit_of(&profile)
            .unwrap_or_else(|| *self.pc_limit.read());
        // Against the limit as set: while it follows the line, the one in force is lower.
        if pc_limit != self.line_follower.set().unwrap_or(WholePcLimit::OFF) {
            self.line_follower.follow(pc_limit);
        }
        if profile.eq_ignore_ascii_case(&self.rule_engine.active_profile()) {
            return false;
        }
        self.rule_engine.set_active_profile(&profile);
        logging::info(format!(
            "The active rule profile is now {profile}, chosen by {:?}",
            self.profile_choice.read().by
        ));
        true
    }

    /// Switches the profile when a listed program started or closed.
    pub fn evaluate_profile(&self) {
        if !self.prerequisites_met || self.stop.load(Ordering::SeqCst) {
            return;
        }
        let changed = {
            let _profile_guard = self.profiles_lock.lock();
            self.apply_profile_locked()
        };
        if changed {
            self.reconcile_after_profile_change();
        }
    }

    /// Saves the change to the profiles, then puts the profile it leaves in force.
    fn change_profiles<F>(&self, change: F) -> Result<ProfilesSnapshot, BackendError>
    where
        F: FnOnce(&mut ProfilesState) -> Result<(), BackendError>,
    {
        let changed;
        {
            let _profile_guard = self.profiles_lock.lock();
            let mut next = self.profiles.read().clone_state();
            change(&mut next)?;
            self.state_store
                .save_profiles(next, |saved| *self.profiles.write() = saved);
            changed = self.apply_profile_locked();
        }
        if changed {
            self.reconcile_after_profile_change();
        }
        Ok(self.profiles())
    }

    fn reconcile_after_profile_change(&self) {
        self.reconciler.reconcile_after_rule_change();
        self.save_quotas(true);
    }

    pub fn use_automatic_profile(&self) -> Result<ProfilesSnapshot, BackendError> {
        self.change_profiles(|next| {
            next.automatic = Some(true);
            Ok(())
        })
    }

    pub fn set_metered_networks_value(
        &self,
        networks: MeteredNetworks,
    ) -> Result<MeteredNetworks, BackendError> {
        let saved = self
            .state_store
            .save_metered_networks(networks, |normalized| {
                *self.metered_networks.write() = normalized;
            });
        self.on_network_changed();
        Ok(saved)
    }

    pub fn set_auto_pause_config_value(
        &self,
        config: AutoPauseConfig,
    ) -> Result<AutoPauseConfig, BackendError> {
        self.state_store
            .save_auto_pause_config(config, |normalized| {
                self.auto_pause_watcher.set_config(normalized);
            });
        self.evaluate_auto_pause();
        Ok(self.auto_pause_watcher.get_config())
    }


    /// The data directory this host stores its state files in.
    pub fn data_dir(&self) -> &std::path::Path {
        &self.data_dir
    }

    /// Uses a pipe of this test's own instead of `\\.\pipe\OpenNetLimit`, so tests never meet
    /// an installed service. Must be set before [`start`](Self::start); has no effect on the
    /// engine itself.
    pub fn with_pipe_name(&self, pipe_name: impl Into<String>) {
        *self.pipe_name.lock() = Some(pipe_name.into());
    }

    /// The address the REST API is listening on, once started.
    pub fn rest_address(&self) -> Option<std::net::SocketAddr> {
        self.rest_handle
            .lock()
            .as_ref()
            .and_then(|handle| handle.local_addr())
    }

    pub fn save_rules(&self, at_stop: bool) {
        let rule_engine = self.rule_engine.clone();
        self.state_store.save_rules("rules", at_stop, |path| {
            rule_engine.save_rules(path).map_err(|e| e.0)
        });
    }

    pub fn save_alerts(&self, at_stop: bool) {
        let alert_tracker = self.alert_tracker.clone();
        self.state_store
            .save_alerts("alert rules", at_stop, |path| alert_tracker.save_rules(path));
    }

    pub fn save_quotas(&self, only_when_due: bool) {
        self.state_store.save_quotas(
            Some(self.quota_tracker.as_ref()),
            self.state_loaded.load(Ordering::SeqCst),
            only_when_due,
        );
    }

    /// Loads saved rules, alerts, quotas, whole-PC limit and Ask mode, then reconciles.
    pub fn load_state(&self) {
        // Lock the data folder first, so files another account left there are set aside.
        let _ = self.state_store.secure_data_folder();
        // First, so saved quotas are in before anything can run the first quota update.
        self.state_store.load_quotas(Some(&self.quota_tracker));
        self.state_store.load_rules(&self.rule_engine);
        self.state_store.load_alerts(&self.alert_tracker);
        let limit = self.state_store.load_pc_limit();
        self.rate_limiter.set_pc_limit(Some(limit));
        *self.pc_limit.write() = limit;
        let retention = self.state_store.load_history_retention();
        *self.history_retention.write() = retention;
        *self.metered_networks.write() = self.state_store.load_metered_networks();
        let profiles = self.state_store.load_profiles();
        *self.profiles.write() = profiles;
        self.auto_pause_watcher
            .set_config(self.state_store.load_auto_pause_config());
        let network = self.applied_network();
        {
            let _profile_guard = self.profiles_lock.lock();
            self.rule_engine.set_network(network.clone());
            if self.apply_profile_locked() {
                // The first apply only puts the loaded profile in force; reconcile runs below.
            }
        }
        self.ask_gate
            .set_metered(network.as_ref().is_some_and(|n| n.metered));
        self.state_store.load_ask_mode(Some(&self.ask_gate));
        let plugins = self.plugin_manager.reload();
        logging::info(format!("Loaded {} plugins", plugins.len()));
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.quota_tracker.update())).is_err() {
            self.state_store
                .record_last_error("quota-start", "Failed to start quota counts");
        }
        self.reconciler.reconcile();
        self.state_loaded.store(true, Ordering::SeqCst);
    }

    /// Initializes the engine (state, driver, maintenance) and starts the pipe and REST front ends.
    pub fn start(self: &Arc<Self>) {
        logging::info("OpenNetLimit-RS engine starting");
        self.initialize_engine();
        self.refresh_driver_signature();
        self.start_frontends();
    }

    /// Checks the on-disk WinDivert driver signature and logs its status, like upstream
    /// `EngineLifecycleController.CheckWinDivertDriverSignature`.
    fn refresh_driver_signature(&self) {
        *self.driver_signature.lock() =
            driver_health::inspect_driver_signature(chrono::Utc::now());
    }

    /// The engine half of [`start`](Self::start): admin check, state load, driver start and
    /// maintenance. Kept separate so tests can exercise it without opening the real pipe/REST.
    fn initialize_engine(self: &Arc<Self>) {
        if self.prerequisites_met {
            self.state_store.clear_last_error(None);
            self.state_store.ensure_data_directory();
            self.load_state();
            self.start_driver_at_boot();
            self.start_maintenance();
        } else {
            self.mark_prerequisite_failure();
        }
    }

    fn mark_prerequisite_failure(&self) {
        let message = onl_engine::interception::WinDivertOpenException::describe_error(5).to_string();
        *self.engine_error.lock() = Some(message);
        self.control_plane.refuse_changes(ADMIN_REQUIRED_MESSAGE);
        self.state_store.record_last_error("engine", "Service not running as administrator");
        logging::critical("Prerequisite validation failed; the packet engine will not start");
    }

    fn start_driver_at_boot(&self) {
        let _gate = self.engine_gate.lock();
        if self.state_store.stay_paused_marker_exists() {
            *self.driver_loaded_reason.lock() = Some(EnginePauseState::UNLOADING_REASON.to_string());
            self.changing_driver.store(true, Ordering::SeqCst);
            self.paused.store(true, Ordering::SeqCst);
            self.stay_paused.store(true, Ordering::SeqCst);
            logging::info("The packet engine stays paused, as asked before the restart");
            let reason = match self.interceptor.driver_unloader().unload(&CancelToken::new()) {
                Ok(reason) => reason,
                Err(_) => Some(EnginePauseState::UNLOADING_REASON.to_string()),
            };
            *self.driver_loaded_reason.lock() = reason;
            self.changing_driver.store(false, Ordering::SeqCst);
            return;
        }
        if let Some(trigger) = self.auto_pause_watcher.find_active_trigger() {
            *self.driver_loaded_reason.lock() = Some(EnginePauseState::UNLOADING_REASON.to_string());
            self.changing_driver.store(true, Ordering::SeqCst);
            self.paused.store(true, Ordering::SeqCst);
            *self.auto_paused_by_process.write() = Some(trigger.clone());
            logging::info(format!(
                "The packet engine starts auto-paused because {trigger} is already running"
            ));
            let reason = match self.interceptor.driver_unloader().unload(&CancelToken::new()) {
                Ok(reason) => reason,
                Err(_) => Some(EnginePauseState::UNLOADING_REASON.to_string()),
            };
            *self.driver_loaded_reason.lock() = reason;
            self.changing_driver.store(false, Ordering::SeqCst);
            return;
        }
        match self.interceptor.start() {
            Ok(()) => {
                self.engine_started.store(true, Ordering::SeqCst);
                self.start_etw_dns_watcher();
                logging::info("Packet engine started");
            }
            Err(error) => {
                self.etw_dns.stop();
                let message = describe_start_failure(&error);
                logging::critical(format!("The packet engine couldn't start: {message}"));
                *self.engine_error.lock() = Some(message.clone());
                self.state_store
                    .record_last_error("engine", &format!("Failed to start the packet engine: {message}"));
            }
        }
    }

    /// Starts the ETW DNS-Client watcher alongside the packet interceptor. Non-fatal: it falls
    /// back to port-53 DNS parsing when ETW refuses a session.
    fn start_etw_dns_watcher(&self) {
        if self.etw_dns.start() {
            eprintln!("ETW DNS attribution active (Microsoft-Windows-DNS-Client Events 3006/3008)");
        } else if let Some(reason) = self.etw_dns.degraded_reason() {
            eprintln!("ETW DNS attribution degraded: {reason}");
        }
    }

    fn stop_etw_dns_watcher(&self) {
        self.etw_dns.stop();
    }

    fn start_frontends(self: &Arc<Self>) {
        let backend: Arc<dyn ServiceBackend> = self.clone();
        // The control pipe stays up even when the engine can't start.
        let mut pipe = PipeServer::new(backend.clone());
        if let Some(name) = self.pipe_name.lock().clone() {
            pipe = pipe.with_pipe_name(name);
        }
        let weak = Arc::downgrade(self);
        pipe = pipe.with_name_taken_changed(Arc::new(move |reason| {
            if let Some(host) = weak.upgrade() {
                match reason {
                    Some(reason) => host.state_store.record_last_error("pipe", reason),
                    None => host.state_store.clear_last_error(Some("pipe")),
                }
            }
        }));
        let weak = Arc::downgrade(self);
        pipe = pipe.with_restart_failed(Arc::new(move |message| {
            if let Some(host) = weak.upgrade() {
                host.state_store.record_last_error("pipe", message);
            }
        }));
        let pipe = Arc::new(pipe);
        match pipe.start() {
            Ok(handle) => {
                *self.pipe_handle.lock() = Some(handle);
                logging::info("IPC pipe server started");
            }
            Err(error) => logging::error(format!(
                "The IPC pipe server couldn't start: {error}"
            )),
        }
        if self.rest_options.enabled() {
            let router = Arc::new(RestApiRouter::new(backend, self.rest_options.clone()));
            let server = Arc::new(RestApiServer::new(router, self.rest_options.clone()));
            match server.start() {
                Ok(handle) => {
                    for url in handle.urls() {
                        logging::info(format!("REST API listening on {url}"));
                    }
                    *self.rest_handle.lock() = Some(handle);
                }
                Err(error) => {
                    logging::error(format!("The REST API server couldn't start: {error}"));
                    self.state_store
                        .record_last_error("api", &format!("The REST API server couldn't start: {error}"));
                }
            }
        }
    }

    fn start_maintenance(self: &Arc<Self>) {
        let mut guard = self.maintenance.lock();
        if guard.is_some() {
            return;
        }
        {
            // One background worker resolves reverse-DNS names so the maintenance loop and packet
            // path never wait on DNS. The cache itself lives in `reverse_dns`.
            let mut queue = self.reverse_dns_queue.lock();
            if queue.is_none() {
                let (tx, rx) = std::sync::mpsc::sync_channel::<IpAddr>(256);
                let resolver = self.reverse_dns.clone();
                if std::thread::Builder::new()
                    .name("OpenNetLimit.ReverseDns".to_string())
                    .spawn(move || {
                        for address in rx {
                            let _ = resolver.resolve_blocking(address);
                        }
                    })
                    .is_ok()
                {
                    *queue = Some(tx);
                }
            }
        }
        let stats = match TrafficStatsDb::new(self.state_store.stats_db_path()) {
            Ok(db) => {
                let db = Arc::new(db);
                self.control_plane.set_stats_provider(db.clone());
                *self.stats.lock() = Some(db.clone());
                let delay = chrono::Duration::from_std(STATS_PURGE_INITIAL_DELAY)
                    .unwrap_or_else(|_| chrono::Duration::hours(1));
                *self.next_cleanup_at.lock() = Some(chrono::Utc::now() + delay);
                Some(db)
            }
            Err(error) => {
                logging::warn(format!("Failed to initialize stats database; statistics will be unavailable: {error}"));
                None
            }
        };
        let weak: Weak<EngineHost> = Arc::downgrade(self);
        let handle = std::thread::Builder::new()
            .name("OpenNetLimit.Maintenance".to_string())
            .spawn(move || maintenance_loop(weak, stats))
            .ok();
        *guard = handle;
        drop(guard);
        self.start_latency_monitor();
    }

    /// Starts the latency sampler once. It also checks the scheduled speed test; when tracking
    /// is off it sends no pings.
    fn start_latency_monitor(self: &Arc<Self>) {
        if self.latency_thread_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let weak = Arc::downgrade(self);
        let _ = std::thread::Builder::new()
            .name("OpenNetLimit.Latency".to_string())
            .spawn(move || {
                let mut last_sample: Option<Instant> = None;
                let mut last_success: Option<i64> = None;
                let mut last_jitter: Option<i64> = None;
                let mut recent_rtts: std::collections::VecDeque<i64> = std::collections::VecDeque::new();
                let mut recent_results: std::collections::VecDeque<bool> = std::collections::VecDeque::new();
                let mut last_schedule_check = Instant::now();
                loop {
                    let Some(host) = weak.upgrade() else { return };
                    if host.stop.load(Ordering::SeqCst) {
                        return;
                    }
                    let enabled = host.quality.read().latency_monitoring;
                    let active = enabled && !host.paused.load(Ordering::SeqCst) && host.interceptor.is_running();
                    let due = active && last_sample.is_none_or(|at: Instant| at.elapsed() >= Duration::from_secs(15));
                    if due {
                        last_sample = Some(Instant::now());
                        let (target, rtt) = host.ping_target.ping(Duration::from_secs(1));
                        let jitter = match (rtt, last_success) {
                            (Some(now), Some(prev)) => Some((now - prev).abs()),
                            _ => None,
                        };
                        if let Some(ms) = rtt {
                            last_success = Some(ms);
                            if jitter.is_some() {
                                last_jitter = jitter;
                            }
                            recent_rtts.push_back(ms);
                            if recent_rtts.len() > 12 {
                                recent_rtts.pop_front();
                            }
                        }
                        recent_results.push_back(rtt.is_some());
                        if recent_results.len() > 12 {
                            recent_results.pop_front();
                        }
                        let at = chrono::Utc::now();
                        if let Some(db) = host.stats.lock().clone() {
                            let _ = db.record_latency_sample(at, rtt, jitter);
                        }
                        let avg = if recent_rtts.is_empty() {
                            None
                        } else {
                            Some(recent_rtts.iter().sum::<i64>() / recent_rtts.len() as i64)
                        };
                        let lost = recent_results.iter().filter(|ok| !**ok).count();
                        let loss = (!recent_results.is_empty())
                            .then(|| 100.0 * lost as f64 / recent_results.len() as f64);
                        let summary = LatencySummary {
                            last_rtt_ms: rtt,
                            last_lost: rtt.is_none(),
                            avg_rtt_ms: avg,
                            jitter_ms: if rtt.is_some() { jitter.or(last_jitter) } else { last_jitter },
                            loss_percent: loss,
                            target: target.map(|ip| ip.to_string()),
                            last_sample_at: Some(at),
                        };
                        *host.latency_summary.lock() = summary;
                    }
                    if last_schedule_check.elapsed() >= Duration::from_secs(30) {
                        last_schedule_check = Instant::now();
                        host.maybe_run_scheduled_speed_test();
                    }
                    drop(host);
                    std::thread::sleep(Duration::from_millis(250));
                }
            });
    }

    fn quality_status(&self) -> QualityStatus {
        let settings = self.quality.read().clone();
        let latency = self.latency_summary.lock().clone();
        let mut speed_tests = self
            .stats
            .lock()
            .clone()
            .and_then(|db| db.get_speed_tests(20).ok())
            .unwrap_or_default();
        if let Some(latest) = self.speed_test_latest.lock().clone() {
            if speed_tests.first().map(|r| r.finished_at) != Some(latest.finished_at) {
                speed_tests.insert(0, latest);
                speed_tests.truncate(20);
            }
        }
        QualityStatus {
            settings,
            effective_ping_target: Some(self.ping_target.display()),
            latency,
            speed_test_running: self.speed_test_running.load(Ordering::SeqCst),
            speed_tests,
        }
    }

    fn set_quality_settings(&self, change: QualitySettingsChange) -> Result<QualityStatus, BackendError> {
        let current = self.quality.read().clone();
        let next = change.apply_to(current).map_err(BackendError::invalid)?;
        save_quality_settings(&self.data_dir.join("quality.json"), &next)
            .map_err(|error| BackendError::unavailable(format!("couldn't save quality settings: {error}")))?;
        self.ping_target.apply_settings(&next);
        *self.quality.write() = next;
        Ok(self.quality_status())
    }

    fn run_speed_test_now(&self) -> Result<bool, BackendError> {
        if self.speed_test_running.swap(true, Ordering::SeqCst) {
            return Ok(false);
        }
        let base_url = self.quality.read().speed_test_base_url().to_string();
        let ping_target = self.ping_target.clone();
        let stats = self.stats.lock().clone();
        let running = self.speed_test_running.clone();
        let latest = self.speed_test_latest.clone();
        let spawned = std::thread::Builder::new()
            .name("OpenNetLimit.SpeedTest".to_string())
            .spawn(move || {
                let result = crate::speed_test::run_speed_test(&ping_target, &base_url);
                if let Some(db) = stats {
                    let _ = db.record_speed_test(&result);
                }
                *latest.lock() = Some(result);
                running.store(false, Ordering::SeqCst);
            });
        if let Err(error) = spawned {
            self.speed_test_running.store(false, Ordering::SeqCst);
            return Err(BackendError::internal(format!("couldn't start the speed test: {error}")));
        }
        Ok(true)
    }

    /// Sees which apps moved internet traffic for the first time and announces each once when
    /// alerts are on. The first run seeds silently from current processes and app history.
    fn detect_new_apps(&self) {
        if !self.new_apps_seeded.load(Ordering::SeqCst) {
            let mut apps = self.known_apps.lock();
            for process in self.traffic_monitor.get_all_processes() {
                if process.is_protected {
                    continue;
                }
                if let Some((key, name, path)) = new_app_identity(&process) {
                    apps.entry(key.clone()).or_insert(KnownApp {
                        key,
                        name,
                        path,
                        first_seen_at: chrono::Utc::now(),
                    });
                }
            }
            if let Some(db) = self.stats.lock().clone() {
                if let Ok(entries) = db.get_top_processes(3650, 1_000) {
                    for entry in entries {
                        if entry.process_name.trim().is_empty() {
                            continue;
                        }
                        let key = format!("name:{}", entry.process_name.to_lowercase());
                        apps.entry(key.clone()).or_insert(KnownApp {
                            key,
                            name: entry.process_name,
                            path: None,
                            first_seen_at: chrono::Utc::now(),
                        });
                    }
                }
            }
            save_known_apps(&self.data_dir.join("known-apps.json"), &apps);
            drop(apps);
            self.new_apps_seeded.store(true, Ordering::SeqCst);
            return;
        }
        let alerts_on = *self.new_app_alerts.read();
        let mut fresh: Vec<NewAppEvent> = Vec::new();
        let mut changed = false;
        {
            let mut apps = self.known_apps.lock();
            for process in self.traffic_monitor.get_all_processes() {
                if process.is_protected {
                    continue;
                }
                let internet_received = process.total_bytes_received.saturating_sub(process.local_bytes_received);
                let internet_sent = process.total_bytes_sent.saturating_sub(process.local_bytes_sent);
                if internet_received <= 0 && internet_sent <= 0 {
                    continue;
                }
                let Some((key, name, path)) = new_app_identity(&process) else {
                    continue;
                };
                if apps.contains_key(&key) {
                    continue;
                }
                apps.insert(
                    key.clone(),
                    KnownApp {
                        key,
                        name: name.clone(),
                        path: path.clone(),
                        first_seen_at: chrono::Utc::now(),
                    },
                );
                changed = true;
                if alerts_on {
                    fresh.push(NewAppEvent {
                        id: Uuid::new_v4(),
                        first_seen_at: chrono::Utc::now(),
                        process_id: process.process_id,
                        process_name: name.clone(),
                        process_path: path,
                        message: format!("{name} connected to the internet for the first time."),
                    });
                }
            }
            if changed {
                save_known_apps(&self.data_dir.join("known-apps.json"), &apps);
            }
        }
        if fresh.is_empty() {
            return;
        }
        {
            let mut events = self.new_app_events.lock();
            for event in &fresh {
                while events.len() >= 200 {
                    events.pop_front();
                }
                events.push_back(event.clone());
            }
        }
        for event in &fresh {
            logging::info(format!("New app online: {}", event.message));
            self.dispatch_plugin_event("app.firstSeen", Some(event));
        }
    }

    fn new_app_alerts_status(&self) -> NewAppAlertsStatus {
        NewAppAlertsStatus {
            enabled: *self.new_app_alerts.read(),
            events: self.new_app_events.lock().iter().cloned().collect(),
        }
    }

    fn set_new_app_alerts_setting(&self, enabled: bool) -> Result<NewAppAlertsStatus, BackendError> {
        save_new_app_alerts(&self.data_dir.join("notifications.json"), enabled)
            .map_err(|error| BackendError::unavailable(format!("couldn't save notification settings: {error}")))?;
        *self.new_app_alerts.write() = enabled;
        Ok(self.new_app_alerts_status())
    }

    fn ip_names_status(&self) -> IpNamesStatus {
        ip_names_status_from(&self.ip_names.read())
    }

    fn ip_name_for(&self, ip: &str) -> Option<String> {
        let canonical = ip.trim().parse::<IpAddr>().ok()?.to_string();
        self.ip_names.read().get(&canonical).cloned()
    }

    fn ip_name_for_endpoint(&self, endpoint: &str) -> Option<String> {
        ip_from_endpoint(endpoint).and_then(|ip| self.ip_name_for(&ip.to_string()))
    }

    fn set_ip_name_setting(&self, ip: &str, name: &str) -> Result<IpNamesStatus, BackendError> {
        let canonical = normalize_ip_name_ip(ip).map_err(BackendError::invalid)?;
        let trimmed = name.trim();
        let mut names = self.ip_names.read().clone();
        if trimmed.is_empty() {
            names.remove(&canonical);
        } else {
            let label = normalize_ip_name_label(trimmed).map_err(BackendError::invalid)?;
            if !names.contains_key(&canonical) && names.len() >= MAX_IP_NAMES {
                return Err(BackendError::invalid(format!(
                    "At most {MAX_IP_NAMES} IP names can be saved."
                )));
            }
            names.insert(canonical, label);
        }
        save_ip_names(&self.data_dir.join("ip-names.json"), &names).map_err(|error| {
            BackendError::unavailable(format!("couldn't save IP names: {error}"))
        })?;
        *self.ip_names.write() = names.clone();
        Ok(ip_names_status_from(&names))
    }

    /// Runs a scheduled speed test when due, skipping metered connections.
    fn maybe_run_scheduled_speed_test(self: &Arc<Self>) {
        let Some(interval) = self.quality.read().speed_test_schedule.interval_seconds() else {
            return;
        };
        if self.speed_test_running.load(Ordering::SeqCst) {
            return;
        }
        if self.applied_network().is_some_and(|network| network.metered) {
            return;
        }
        let now = chrono::Utc::now();
        let latest = self.speed_test_latest.lock().clone();
        let db_last = self
            .stats
            .lock()
            .clone()
            .and_then(|db| db.get_speed_tests(1).ok())
            .and_then(|tests| tests.into_iter().next());
        let last_finished = [latest, db_last]
            .into_iter()
            .flatten()
            .map(|result| result.finished_at)
            .max();
        let due = match last_finished {
            Some(last) => (now - last).num_seconds() >= interval,
            None => (now - self.started_at).num_seconds() >= 60,
        };
        if due {
            let _ = self.run_speed_test_now();
        }
    }

    fn record_stats(&self) {
        let stats = self.stats.lock().clone();
        if let Some(db) = stats {
            let usage = self.traffic_monitor.take_usage();
            if usage
                .processes
                .iter()
                .any(|p| p.bytes_received != 0 || p.bytes_sent != 0)
                || usage.line_download_bytes_per_second > 0
                || usage.line_upload_bytes_per_second > 0
            {
                match db.record_usage(&usage) {
                    Ok(()) => self.control_plane.save_problems().saved("history"),
                    Err(error) => {
                        logging::warn(format!("Recording traffic statistics failed: {error}"));
                        self.control_plane.save_problems().failed(
                            "history",
                            onl_core::ipc::ServiceProblem::of(
                                onl_core::ipc::service_problem_kinds::HISTORY,
                                Some(&self.state_store.stats_db_path().display().to_string()),
                                &error.to_string(),
                            ),
                        );
                    }
                }
            }
        }
    }

    /// Writes the queued connection decisions to SQLite. Called from the maintenance loop and at
    /// shutdown, never from the packet or flow thread.
    fn flush_connection_events(&self, stats: Option<&TrafficStatsDb>) {
        let events: Vec<ConnectionEventRecord> = {
            let mut pending = self.pending_connection_events.lock();
            if pending.is_empty() {
                return;
            }
            std::mem::take(&mut *pending)
        };
        let Some(db) = stats else { return };
        if let Err(error) = db.record_connection_events(&events) {
            logging::warn(format!("Recording the connection history failed: {error}"));
        }
    }

    /// Writes queued URLs/hostnames from advanced mode to SQLite.
    fn flush_url_events(&self, stats: Option<&TrafficStatsDb>) {
        let events: Vec<UrlLogEntry> = {
            let mut pending = self.pending_url_events.lock();
            if pending.is_empty() {
                return;
            }
            pending.drain(..).collect()
        };
        let Some(db) = stats else { return };
        if let Err(error) = db.record_url_events(&events) {
            logging::warn(format!("Recording the URL log failed: {error}"));
        }
    }

    fn url_log_status(&self, query: UrlLogQuery) -> Result<UrlLogStatus, BackendError> {
        let stats = self
            .stats
            .lock()
            .clone()
            .ok_or_else(|| BackendError::unavailable("history unavailable"))?;
        self.flush_url_events(Some(&stats));
        let entries = stats
            .get_url_events(&query.normalized())
            .map_err(|e| BackendError::internal(e.to_string()))?;
        Ok(UrlLogStatus {
            enabled: *self.url_logging.read(),
            entries,
        })
    }

    fn set_url_logging_setting(
        &self,
        change: UrlLogSettingsChange,
    ) -> Result<UrlLogSettings, BackendError> {
        if change.is_empty() {
            return Err(BackendError::invalid(
                "give {\"urlLogging\": true} or {\"urlLogging\": false}",
            ));
        }
        let current = UrlLogSettings {
            url_logging: *self.url_logging.read(),
        };
        let next = change.apply_to(current);
        save_url_log_settings(&self.data_dir.join("advanced.json"), &next).map_err(|error| {
            BackendError::unavailable(format!("couldn't save URL logging settings: {error}"))
        })?;
        *self.url_logging.write() = next.url_logging;
        self.interceptor.url_capture().set_enabled(next.url_logging);
        Ok(next)
    }

    fn clear_url_log_setting(&self) -> Result<bool, BackendError> {
        let stats = self
            .stats
            .lock()
            .clone()
            .ok_or_else(|| BackendError::unavailable("history unavailable"))?;
        self.pending_url_events.lock().clear();
        stats
            .clear_url_events()
            .map_err(|e| BackendError::internal(e.to_string()))?;
        Ok(true)
    }

    /// Snapshots the open flows into the history database. Host labels use an observed DNS/SNI
    /// name first, then a cached reverse-DNS name, else the IP itself.
    fn record_flow_history(&self, stats: Option<&TrafficStatsDb>) {
        let Some(db) = stats else { return };
        let now = chrono::Utc::now();
        let dns_cache = self.interceptor.dns_cache();
        let connections = self.flows.get_active_connections();
        if connections.is_empty() {
            return;
        }
        let own_pid = std::process::id();
        let mut flows = Vec::with_capacity(connections.len());
        for connection in connections {
            if connection.process_id == own_pid {
                continue;
            }
            let address = connection.flow_key.remote_address;
            let observed = self
                .flows
                .names_of(&connection.flow_key, dns_cache, address)
                .and_then(|names| names.into_iter().next())
                .or_else(|| dns_cache.lookup_domain(address));
            let mut host = observed.or_else(|| self.reverse_dns.resolve(address));
            if host.is_none() && !address.is_loopback() && !self.reverse_dns.is_cached(address) {
                if let Some(queue) = self.reverse_dns_queue.lock().as_ref() {
                    let _ = queue.try_send(address);
                }
            }
            let host = host.take().unwrap_or_else(|| address.to_string());
            flows.push(ConnectionFlowRecord {
                protocol: connection.flow_key.protocol.as_protocol_str().to_string(),
                local_address: connection.flow_key.local_address.to_string(),
                local_port: connection.flow_key.local_port,
                remote_address: address.to_string(),
                remote_port: connection.flow_key.remote_port,
                established_at: connection.established_at,
                last_seen_at: now,
                process_id: connection.process_id,
                process_name: connection.process_name,
                process_path: connection.process_path,
                host: Some(host),
                bytes_received: connection.bytes_received,
                bytes_sent: connection.bytes_sent,
            });
        }
        if let Err(error) = db.upsert_connection_flows(&flows) {
            logging::warn(format!("Recording connection flow history failed: {error}"));
        }
    }

    fn flush_and_dispose_stats(&self) {
        self.record_stats();
        let stats = self.stats.lock().take();
        if let Some(db) = stats {
            self.flush_connection_events(Some(&db));
            self.flush_url_events(Some(&db));
            self.record_flow_history(Some(&db));
            db.dispose();
        }
    }

    /// Stops maintenance and the interceptor, saves state, flushes history and closes the front ends.
    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        self.line_follower.stop();
        let handle = self.maintenance.lock().take();
        if let Some(handle) = handle {
            if handle.thread().id() != std::thread::current().id() {
                let _ = handle.join();
            }
        }
        {
            let _gate = self.engine_gate.lock();
            self.stop_etw_dns_watcher();
            self.interceptor.stop();
            if self.state_loaded.load(Ordering::SeqCst) {
                self.save_rules(true);
                self.save_alerts(true);
                if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.quota_tracker.update()))
                    .is_err()
                {
                    logging::warn("The last quota update before stopping failed");
                }
                self.save_quotas(false);
            }
            self.flush_and_dispose_stats();
        }
        if let Some(handle) = self.pipe_handle.lock().take() {
            handle.stop();
        }
        if let Some(handle) = self.rest_handle.lock().take() {
            handle.stop();
        }
        self.network.dispose();
        self.service_hosts.set_fast_refresh(false);
        self.traffic_monitor.dispose();
        logging::info("OpenNetLimit-RS engine stopped");
        let _ = self.data_dir();
    }

    pub fn pause_engine(&self, stay_paused: bool) -> Result<DiagnosticInfo, BackendError> {
        if !self.prerequisites_met {
            return Ok(self.diagnostics());
        }
        let _gate = self.engine_gate.lock();
        if self.stop.load(Ordering::SeqCst) {
            return Ok(self.diagnostics());
        }
        *self.driver_loaded_reason.lock() = Some(EnginePauseState::UNLOADING_REASON.to_string());
        self.changing_driver.store(true, Ordering::SeqCst);
        self.paused.store(true, Ordering::SeqCst);
        *self.auto_paused_by_process.write() = None;
        *self.engine_error.lock() = None;
        self.stop_etw_dns_watcher();
        self.interceptor.stop();
        let stay = self.state_store.set_stay_paused_marker(stay_paused);
        self.stay_paused.store(stay, Ordering::SeqCst);
        logging::info("Packet engine paused");
        let reason = match self.interceptor.driver_unloader().unload(&CancelToken::new()) {
            Ok(reason) => reason,
            Err(_) => Some(EnginePauseState::UNLOADING_REASON.to_string()),
        };
        *self.driver_loaded_reason.lock() = reason;
        self.changing_driver.store(false, Ordering::SeqCst);
        Ok(self.diagnostics())
    }

    pub fn resume_engine(&self) -> Result<DiagnosticInfo, BackendError> {
        if !self.prerequisites_met {
            return Ok(self.diagnostics());
        }
        let _gate = self.engine_gate.lock();
        if self.stop.load(Ordering::SeqCst) || (!self.paused.load(Ordering::SeqCst) && self.interceptor.is_running()) {
            return Ok(self.diagnostics());
        }
        let was_paused = self.paused.load(Ordering::SeqCst);
        let unloader = self.interceptor.driver_unloader();
        if was_paused && unloader.is_stop_pending() {
            let why = unloader.why_loaded();
            if why.stop_pending {
                if let Some(reason) = why.reason {
                    let refusal = format!("It can't resume until the driver finishes unloading. {reason}");
                    *self.engine_error.lock() = Some(refusal);
                    *self.driver_loaded_reason.lock() = Some(reason);
                    return Ok(self.diagnostics());
                }
            }
        }
        let driver_was_unloaded = was_paused && unloader.is_unloaded();
        if was_paused {
            *self.engine_error.lock() = None;
        } else if self.engine_error.lock().is_none() && self.engine_started.load(Ordering::SeqCst) {
            *self.engine_error.lock() = Some(EnginePauseState::STOPPED_AFTER_ERRORS.to_string());
        }
        *self.driver_loaded_reason.lock() = Some(EnginePauseState::LOADING_REASON.to_string());
        self.changing_driver.store(true, Ordering::SeqCst);
        self.stop_etw_dns_watcher();
        self.interceptor.stop();
        match self.interceptor.start() {
            Ok(()) => {
                *self.engine_error.lock() = None;
                self.paused.store(false, Ordering::SeqCst);
                *self.auto_paused_by_process.write() = None;
                *self.driver_loaded_reason.lock() = None;
                let stay = self.state_store.set_stay_paused_marker(false);
                self.stay_paused.store(stay, Ordering::SeqCst);
                self.engine_started.store(true, Ordering::SeqCst);
                self.state_store.clear_last_error(Some("engine"));
                self.start_etw_dns_watcher();
                self.refresh_driver_signature();
                logging::info("Packet engine resumed");
            }
            Err(error) => {
                let message = describe_start_failure(&error);
                logging::error(format!("Resuming the packet engine failed: {message}"));
                *self.engine_error.lock() = Some(message);
                if driver_was_unloaded {
                    let reason = match unloader.unload(&CancelToken::new()) {
                        Ok(reason) => reason,
                        Err(_) => None,
                    };
                    *self.driver_loaded_reason.lock() = reason;
                } else {
                    *self.driver_loaded_reason.lock() = unloader.why_loaded().reason;
                }
            }
        }
        self.changing_driver.store(false, Ordering::SeqCst);
        Ok(self.diagnostics())
    }

    /// Every two seconds: programs that started or closed can switch the profile and pause the engine.
    pub fn evaluate_auto_pause(&self) {
        if !self.prerequisites_met || self.stop.load(Ordering::SeqCst) {
            return;
        }
        let current_trigger = self.auto_paused_by_process.read().clone();
        let evaluation = self.auto_pause_watcher.evaluate(
            self.paused.load(Ordering::SeqCst),
            current_trigger.is_some(),
            self.stay_paused.load(Ordering::SeqCst),
            current_trigger.as_deref(),
        );
        match (evaluation.decision, evaluation.trigger_process) {
            (AutoPauseDecision::Pause, Some(trigger)) => self.pause_for_auto_pause(trigger),
            (AutoPauseDecision::UpdateTrigger, Some(trigger)) => {
                self.update_auto_pause_trigger(trigger)
            }
            (AutoPauseDecision::Resume, _) => self.resume_from_auto_pause(),
            _ => {}
        }
    }

    fn pause_for_auto_pause(&self, process_name: String) {
        if !self.prerequisites_met {
            return;
        }
        let _gate = self.engine_gate.lock();
        if self.stop.load(Ordering::SeqCst) || self.paused.load(Ordering::SeqCst) {
            return;
        }
        *self.driver_loaded_reason.lock() = Some(EnginePauseState::UNLOADING_REASON.to_string());
        self.changing_driver.store(true, Ordering::SeqCst);
        self.paused.store(true, Ordering::SeqCst);
        *self.auto_paused_by_process.write() = Some(process_name.clone());
        *self.engine_error.lock() = None;
        self.stop_etw_dns_watcher();
        self.interceptor.stop();
        logging::info(format!("Packet engine auto-paused because {process_name} started"));
        let reason = match self.interceptor.driver_unloader().unload(&CancelToken::new()) {
            Ok(reason) => reason,
            Err(_) => Some(EnginePauseState::UNLOADING_REASON.to_string()),
        };
        *self.driver_loaded_reason.lock() = reason;
        self.changing_driver.store(false, Ordering::SeqCst);
    }

    fn update_auto_pause_trigger(&self, process_name: String) {
        let _gate = self.engine_gate.lock();
        if !self.stop.load(Ordering::SeqCst)
            && self.paused.load(Ordering::SeqCst)
            && self.auto_paused_by_process.read().is_some()
        {
            *self.auto_paused_by_process.write() = Some(process_name);
        }
    }

    fn resume_from_auto_pause(&self) {
        if !self.prerequisites_met
            || !self.paused.load(Ordering::SeqCst)
            || self.auto_paused_by_process.read().is_none()
            || self.stay_paused.load(Ordering::SeqCst)
        {
            return;
        }
        let _gate = self.engine_gate.lock();
        if self.stop.load(Ordering::SeqCst)
            || !self.paused.load(Ordering::SeqCst)
            || self.auto_paused_by_process.read().is_none()
            || self.stay_paused.load(Ordering::SeqCst)
        {
            return;
        }
        let unloader = self.interceptor.driver_unloader();
        if unloader.is_stop_pending() && unloader.why_loaded().reason.is_some() {
            return;
        }
        let driver_was_unloaded = unloader.is_unloaded();
        *self.engine_error.lock() = None;
        *self.driver_loaded_reason.lock() = Some(EnginePauseState::LOADING_REASON.to_string());
        self.changing_driver.store(true, Ordering::SeqCst);
        self.stop_etw_dns_watcher();
        self.interceptor.stop();
        match self.interceptor.start() {
            Ok(()) => {
                let previous_trigger = self.auto_paused_by_process.read().clone();
                *self.engine_error.lock() = None;
                self.paused.store(false, Ordering::SeqCst);
                *self.auto_paused_by_process.write() = None;
                *self.driver_loaded_reason.lock() = None;
                self.engine_started.store(true, Ordering::SeqCst);
                self.state_store.clear_last_error(Some("engine"));
                self.start_etw_dns_watcher();
                self.refresh_driver_signature();
                logging::info(format!(
                    "Packet engine automatically resumed after {} exited",
                    previous_trigger.unwrap_or_else(|| "the watched process".to_string())
                ));
            }
            Err(error) => {
                let message = describe_start_failure(&error);
                logging::error(format!("Resuming the packet engine automatically failed: {message}"));
                *self.engine_error.lock() = Some(message);
                *self.auto_paused_by_process.write() = None;
                if driver_was_unloaded {
                    let reason = match unloader.unload(&CancelToken::new()) {
                        Ok(reason) => reason,
                        Err(_) => None,
                    };
                    *self.driver_loaded_reason.lock() = reason;
                } else {
                    *self.driver_loaded_reason.lock() = unloader.why_loaded().reason;
                }
            }
        }
        self.changing_driver.store(false, Ordering::SeqCst);
    }

    fn set_pc_limit_inner(&self, update: impl FnOnce(WholePcLimit) -> WholePcLimit) -> Result<WholePcLimit, BackendError> {
        let _profile_guard = self.profiles_lock.lock();
        let result = self.state_store.update_pc_limit(
            || *self.pc_limit.read(),
            update,
            |limit| {
                *self.pc_limit.write() = limit;
                let active = self.rule_engine.active_profile();
                if self.profiles.read().pc_limit_of(&active).is_none() {
                    self.line_follower.follow(limit);
                }
            },
        );
        result.map_err(BackendError::invalid)
    }

    /// Removes a stay-paused marker a resume couldn't, at most once per 30 seconds and never
    /// while a pause/resume holds the engine gate (mirrors `RetryClearingStayPaused`).
    fn retry_clearing_stay_paused(&self) {
        let now = onl_engine::clock::monotonic_ms();
        let last = self.last_stay_paused_retry_ms.load(Ordering::SeqCst);
        if last >= 0 && now - last < STAY_PAUSED_RETRY_EVERY_MS {
            return;
        }
        let Some(_gate) = self.engine_gate.try_lock() else {
            return;
        };
        if self.stay_paused.load(Ordering::SeqCst)
            && !self.paused.load(Ordering::SeqCst)
            && !self.stop.load(Ordering::SeqCst)
        {
            self.last_stay_paused_retry_ms.store(now, Ordering::SeqCst);
            let stay = self.state_store.set_stay_paused_marker(false);
            self.stay_paused.store(stay, Ordering::SeqCst);
        }
    }

    /// Exposed for tests and diagnostics: whether the engine host considers itself admin.
    pub fn prerequisites_met(&self) -> bool {
        self.prerequisites_met
    }

    /// Exposed for tests: the interceptor (not started unless `start` was called).
    pub fn interceptor(&self) -> &WinDivertInterceptor {
        &self.interceptor
    }

    /// Replaces the process list the auto-pause watcher reads (tests).
    pub fn set_auto_pause_process_source(
        &self,
        enumerator: impl Fn() -> Vec<String> + Send + Sync + 'static,
    ) {
        self.auto_pause_watcher.set_enumerator(enumerator);
    }

    pub fn auto_pause_watcher(&self) -> Arc<AutoPauseWatcher> {
        self.auto_pause_watcher.clone()
    }
}

fn same_connection(a: &OpenConnection, b: &OpenConnection) -> bool {
    a.process_id == b.process_id
        && a.protocol.eq_ignore_ascii_case(&b.protocol)
        && a.local_address.eq_ignore_ascii_case(&b.local_address)
        && a.local_port == b.local_port
        && a.remote_address.eq_ignore_ascii_case(&b.remote_address)
        && a.remote_port == b.remote_port
}

fn describe_start_failure(error: &StartError) -> String {
    match error {
        StartError::Open(open) => format!("{} (Windows error {})", open.reason(), open.native_error_code),
        StartError::Preflight(message) => message.clone(),
        other => other.to_string(),
    }
}

fn new_app_identity(process: &ProcessTrafficInfo) -> Option<(String, String, Option<String>)> {
    let name = process.process_name.trim();
    if name.is_empty() {
        return None;
    }
    if BandwidthRule::is_service_host(name, process.process_path.as_deref()) {
        if let Some(services) = process.services.as_ref().filter(|list| !list.is_empty()) {
            let joined = services.join("+");
            return Some((
                format!("service:{}", joined.to_lowercase()),
                joined,
                process.process_path.clone(),
            ));
        }
    }
    Some((format!("name:{}", name.to_lowercase()), name.to_string(), process.process_path.clone()))
}

fn ip_names_status_from(names: &BTreeMap<String, String>) -> IpNamesStatus {
    IpNamesStatus {
        names: names
            .iter()
            .map(|(ip, name)| IpNameEntry {
                ip: ip.clone(),
                name: name.clone(),
            })
            .collect(),
    }
}

fn load_ip_names(path: &std::path::Path) -> BTreeMap<String, String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return BTreeMap::new();
    };
    let Ok(file) = serde_json::from_str::<IpNamesFile>(&text) else {
        return BTreeMap::new();
    };
    let mut names = BTreeMap::new();
    for entry in file.names {
        if names.len() >= MAX_IP_NAMES {
            break;
        }
        let Ok(ip) = normalize_ip_name_ip(&entry.ip) else {
            continue;
        };
        let Ok(label) = normalize_ip_name_label(&entry.name) else {
            continue;
        };
        names.insert(ip, label);
    }
    names
}

fn save_ip_names(
    path: &std::path::Path,
    names: &BTreeMap<String, String>,
) -> Result<(), String> {
    let file = IpNamesFile {
        names: names
            .iter()
            .map(|(ip, name)| IpNameEntry {
                ip: ip.clone(),
                name: name.clone(),
            })
            .collect(),
    };
    let json = serde_json::to_string_pretty(&file).map_err(|e| e.to_string())?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(path, json).map_err(|e| e.to_string())
}

fn load_known_apps(path: &std::path::Path) -> (HashMap<String, KnownApp>, bool) {
    match std::fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str::<KnownAppsFile>(&text) {
            Ok(file) => (
                file.apps.into_iter().map(|app| (app.key.clone(), app)).collect(),
                true,
            ),
            Err(_) => (HashMap::new(), true),
        },
        Err(_) => (HashMap::new(), false),
    }
}

fn save_known_apps(path: &std::path::Path, apps: &HashMap<String, KnownApp>) {
    let mut list: Vec<KnownApp> = apps.values().cloned().collect();
    list.sort_by(|a, b| a.key.cmp(&b.key));
    let file = KnownAppsFile { apps: list };
    if let Ok(json) = serde_json::to_string_pretty(&file) {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(path, json);
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct NotificationSettings {
    new_app_alerts: bool,
}

impl Default for NotificationSettings {
    fn default() -> Self {
        Self { new_app_alerts: true }
    }
}

fn load_new_app_alerts(path: &std::path::Path) -> bool {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<NotificationSettings>(&text).ok())
        .map(|settings| settings.new_app_alerts)
        .unwrap_or(true)
}

fn save_new_app_alerts(path: &std::path::Path, enabled: bool) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let json = serde_json::to_string_pretty(&NotificationSettings { new_app_alerts: enabled })
        .map_err(|e| e.to_string())?;
    std::fs::write(path, json).map_err(|e| e.to_string())
}

fn load_url_log_settings(path: &std::path::Path) -> UrlLogSettings {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<UrlLogSettings>(&text).ok())
        .unwrap_or_default()
}

fn save_url_log_settings(path: &std::path::Path, settings: &UrlLogSettings) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut json = serde_json::to_string_pretty(settings).map_err(|e| e.to_string())?;
    json.push('\n');
    std::fs::write(path, json).map_err(|e| e.to_string())
}

fn load_quality_settings(path: &std::path::Path) -> QualitySettings {
    match std::fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str::<QualitySettings>(&text) {
            Ok(settings) => settings.normalized().unwrap_or_default(),
            Err(_) => QualitySettings::default(),
        },
        Err(_) => QualitySettings::default(),
    }
}

fn save_quality_settings(path: &std::path::Path, settings: &QualitySettings) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let json = serde_json::to_string_pretty(settings).map_err(|e| e.to_string())?;
    std::fs::write(path, json).map_err(|e| e.to_string())
}

fn maintenance_loop(weak: Weak<EngineHost>, stats: Option<Arc<TrafficStatsDb>>) {
    let start = Instant::now();
    let mut last_quota = Instant::now();
    let mut last_schedule = Instant::now();
    let mut last_reset_check = Instant::now();
    let mut last_alert = Instant::now();
    let mut last_connection_rates = Instant::now();
    let mut last_connection_events = Instant::now();
    let mut last_flow_history = Instant::now();
    let mut last_reverse_dns_prune = Instant::now();
    let mut last_stats = Instant::now();
    let mut last_purge = Instant::now();
    let mut last_service_refresh = Instant::now();
    let mut last_program_watch = Instant::now();
    let mut last_new_app_check = Instant::now();
    let mut last_stats_purge: Option<Instant> = None;
    loop {
        let Some(host) = weak.upgrade() else { return };
        if host.stop.load(Ordering::SeqCst) {
            return;
        }
        let now = Instant::now();
        if now.duration_since(last_quota) >= Duration::from_millis(250) {
            last_quota = now;
            if host.quota_tracker.update_if_due() {
                host.reconciler.reconcile_if_changed();
                host.save_quotas(true);
            }
        }
        if now.duration_since(last_schedule) >= SCHEDULE_TICK_INTERVAL {
            last_schedule = now;
            if host.reconciler.reconcile_if_changed() {
                logging::info("Rules reapplied: a schedule or quota changed which rules are in force");
            }
        }
        if now.duration_since(last_reset_check) >= QUOTA_RESET_CHECK_INTERVAL {
            last_reset_check = now;
            let today = chrono::Local::now().date_naive();
            let mut last_day = host.last_quota_reset_day.lock();
            if today > *last_day {
                // Each quota resets on its own period with its rule's reset day and scope.
                let reset = host.quota_tracker.reset_ended_periods();
                if reset > 0 {
                    logging::info(format!("{reset} quota period(s) reset"));
                }
                host.reconciler.reconcile();
                host.save_quotas(false);
                *last_day = today;
            }
        }
        if now.duration_since(last_alert) >= ALERT_INTERVAL {
            last_alert = now;
            host.alert_tracker.update();
        }
        if now.duration_since(last_connection_rates) >= CONNECTION_RATE_INTERVAL {
            last_connection_rates = now;
            host.flows.sample_connection_rates();
        }
        if now.duration_since(last_connection_events) >= CONNECTION_EVENT_FLUSH_INTERVAL {
            last_connection_events = now;
            host.flush_connection_events(stats.as_deref());
            host.flush_url_events(stats.as_deref());
        }
        if now.duration_since(last_flow_history) >= FLOW_HISTORY_INTERVAL {
            last_flow_history = now;
            host.record_flow_history(stats.as_deref());
        }
        if now.duration_since(last_reverse_dns_prune) >= REVERSE_DNS_PRUNE_INTERVAL {
            last_reverse_dns_prune = now;
            host.reverse_dns.prune_expired();
        }
        if now.duration_since(last_program_watch) >= PROGRAM_WATCH_INTERVAL {
            last_program_watch = now;
            host.evaluate_profile();
            host.evaluate_auto_pause();
        }
        if now.duration_since(last_new_app_check) >= PROGRAM_WATCH_INTERVAL {
            last_new_app_check = now;
            host.detect_new_apps();
        }
        if now.duration_since(last_stats) >= STATS_INTERVAL {
            last_stats = now;
            host.record_stats();
        }
        // Old traffic history is purged one hour after start and every 24 hours after that,
        // using the configured retention.
        let purge_due = match last_stats_purge {
            None => start.elapsed() >= STATS_PURGE_INITIAL_DELAY,
            Some(last) => now.duration_since(last) >= STATS_PURGE_INTERVAL,
        };
        if purge_due {
            last_stats_purge = Some(now);
            if let Some(db) = &stats {
                let kept = *host.history_retention.read();
                if let Err(error) = db.purge_with_retention(kept.hourly_days, kept.daily_days) {
                    logging::warn(format!("Purging old traffic statistics failed: {error}"));
                }
                *host.last_cleanup_at.lock() = Some(chrono::Utc::now());
                let interval = chrono::Duration::from_std(STATS_PURGE_INTERVAL)
                    .unwrap_or_else(|_| chrono::Duration::hours(24));
                *host.next_cleanup_at.lock() = Some(chrono::Utc::now() + interval);
            }
        }
        if now.duration_since(last_purge) >= FLOW_PURGE_INTERVAL {
            last_purge = now;
            host.flows.purge_stale(chrono::Duration::minutes(5));
        }
        if now.duration_since(last_service_refresh) >= SERVICE_REFRESH_INTERVAL {
            last_service_refresh = now;
            host.service_hosts.refresh();
        }
        drop(host);
        std::thread::sleep(Duration::from_millis(100));
    }
}

impl ServiceBackend for EngineHost {
    fn diagnostics(&self) -> DiagnosticInfo {
        let running = self.interceptor.is_running();
        let changing = self.changing_driver.load(Ordering::SeqCst);
        let paused = self.paused.load(Ordering::SeqCst);
        let mut driver_reason = self.driver_loaded_reason.lock().clone();
        if paused && !changing && driver_reason.as_deref() == Some(EnginePauseState::UNLOADING_REASON) {
            let why = self.interceptor.driver_unloader().why_loaded();
            if why.reason.is_some() || !why.stop_pending {
                driver_reason = why.reason;
                *self.driver_loaded_reason.lock() = driver_reason.clone();
            }
        }
        let mut engine_error = self.engine_error.lock().clone();
        if engine_error.is_none()
            && !changing
            && self.engine_started.load(Ordering::SeqCst)
            && !running
            && !self.stop.load(Ordering::SeqCst)
            && !paused
        {
            engine_error = Some(EnginePauseState::STOPPED_AFTER_ERRORS.to_string());
        }
        if self.stay_paused.load(Ordering::SeqCst)
            && !paused
            && running
            && !self.stop.load(Ordering::SeqCst)
            && !changing
        {
            self.retry_clearing_stay_paused();
        }
        let network: Option<NetworkState> = self.applied_network();
        let active_profile = self.rule_engine.active_profile();
        let now = chrono::Utc::now();
        let active_rules = self
            .rule_engine
            .get_all_rules()
            .iter()
            .filter(|rule| rule.is_active_for(now, network.as_ref(), &active_profile))
            .count() as i32;
        let mut info = DiagnosticInfo {
            protocol_version: onl_core::ipc::PROTOCOL_VERSION,
            running,
            engine_error,
            paused,
            stay_paused: self.stay_paused.load(Ordering::SeqCst),
            auto_paused_by_process: if paused {
                self.auto_paused_by_process.read().clone()
            } else {
                None
            },
            driver_loaded_reason: if paused { driver_reason } else { None },
            changes_refused: self.control_plane.changes_refused(),
            active_flows: self.flows.get_active_connections().len() as i32,
            active_rules,
            active_profile,
            profile_choice: Some(self.profile_choice.read().clone()),
            network,
            packets_delayed: self.interceptor.total_delayed(),
            packets_dropped: self.interceptor.total_dropped(),
            packets_sent: self.interceptor.total_sent(),
            packets_blocked: self.interceptor.total_blocked(),
            started_at: self.started_at,
            virus_total_configured: false,
            virus_total_key_saved: false,
            virus_total_key_in_environment: false,
            problem: self.control_plane.save_problems().newest(),
            stats_retention_days: self.history_retention.read().daily_days,
            stats_hourly_retention_days: self.history_retention.read().hourly_days,
            limit_overruns: self.traffic_monitor.get_limit_overruns(),
            following_line: self.line_follower.status(),
            ..DiagnosticInfo::default()
        };
        self.virus_total_options.describe(&mut info);
        let driver_signature = self.driver_signature.lock().clone();
        driver_health::apply_to_diagnostics(&driver_signature, &mut info);
        info
    }

    fn snapshot(&self) -> TrafficSnapshot {
        self.traffic_monitor.take_snapshot()
    }

    fn processes(&self) -> Vec<ProcessTrafficInfo> {
        use onl_engine::monitoring::TrafficUsageSource;
        self.traffic_monitor.get_all_processes()
    }

    fn rules(&self) -> Vec<BandwidthRule> {
        self.rule_engine.get_all_rules()
    }

    fn rule(&self, id: Uuid) -> Option<BandwidthRule> {
        self.rule_engine.get_rule(id)
    }

    fn add_rule(&self, rule: BandwidthRule) -> Result<BandwidthRule, BackendError> {
        self.rule_engine.add_rule(rule).map_err(|e| BackendError::invalid(e.0))
    }

    fn update_rule(&self, rule: BandwidthRule) -> Result<bool, BackendError> {
        self.rule_engine.try_update_rule(rule).map_err(|e| BackendError::invalid(e.0))
    }

    fn remove_rule(&self, id: Uuid) {
        self.rule_engine.remove_rule(id);
    }

    fn import_rules(&self, json: &str, replace: bool) -> Result<(), BackendError> {
        self.rule_engine
            .import_rules(json, replace)
            .map_err(|e| BackendError::invalid(e.0))
    }

    fn export_rules(&self) -> Result<String, BackendError> {
        self.rule_engine.export_rules().map_err(|e| BackendError::internal(e.0))
    }

    fn group_names(&self) -> Vec<String> {
        self.rule_engine.get_group_names()
    }

    fn rules_by_group(&self, group_name: &str) -> Vec<BandwidthRule> {
        self.rule_engine.get_rules_by_group(group_name)
    }

    fn stats_hourly(&self, process_name: Option<&str>, hours: i32) -> Result<Vec<TrafficStatEntry>, BackendError> {
        let stats = self.stats.lock().clone().ok_or_else(|| BackendError::unavailable("stats unavailable"))?;
        stats
            .get_hourly_stats(process_name, hours)
            .map_err(|e| BackendError::internal(e.to_string()))
    }

    fn stats_daily(&self, process_name: Option<&str>, days: i32) -> Result<Vec<TrafficStatEntry>, BackendError> {
        let stats = self.stats.lock().clone().ok_or_else(|| BackendError::unavailable("stats unavailable"))?;
        stats
            .get_daily_stats(process_name, days)
            .map_err(|e| BackendError::internal(e.to_string()))
    }

    fn stats_top(&self, days: i32, limit: i32) -> Result<Vec<ProcessTotalEntry>, BackendError> {
        let stats = self.stats.lock().clone().ok_or_else(|| BackendError::unavailable("stats unavailable"))?;
        stats
            .get_top_processes(days, limit)
            .map_err(|e| BackendError::internal(e.to_string()))
    }

    fn quotas(&self) -> Vec<QuotaState> {
        self.quota_tracker.get_all_quota_states()
    }

    fn connection_log(&self) -> Vec<ConnectionLogEntry> {
        let mut entries = self.interceptor.get_recent_connection_log(100);
        for entry in &mut entries {
            entry.remote_ip_name = self.ip_name_for_endpoint(&entry.remote_endpoint);
        }
        entries
    }

    fn connection_history(
        &self,
        query: ConnectionHistoryQuery,
    ) -> Result<Vec<ConnectionHistoryEvent>, BackendError> {
        let stats = self
            .stats
            .lock()
            .clone()
            .ok_or_else(|| BackendError::unavailable("history unavailable"))?;
        let mut events = stats
            .get_connection_history(&query)
            .map_err(|e| BackendError::internal(e.to_string()))?;
        for event in &mut events {
            event.remote_ip_name = self.ip_name_for_endpoint(&event.remote_endpoint);
        }
        Ok(events)
    }

    fn host_history(&self, query: HostHistoryQuery) -> Result<Vec<HostUsageEntry>, BackendError> {
        let query = query.normalized();
        let stats = self
            .stats
            .lock()
            .clone()
            .ok_or_else(|| BackendError::unavailable("history unavailable"))?;
        let mut hosts = stats
            .get_host_history(query.days, query.limit)
            .map_err(|e| BackendError::internal(e.to_string()))?;
        for host in &mut hosts {
            host.ip_name = self.ip_name_for(&host.host);
        }
        Ok(hosts)
    }

    fn quality(&self) -> QualityStatus {
        self.quality_status()
    }

    fn set_quality(&self, change: QualitySettingsChange) -> Result<QualityStatus, BackendError> {
        self.set_quality_settings(change)
    }

    fn latency_history(&self, hours: i32) -> Result<Vec<LatencyBucket>, BackendError> {
        let stats = self
            .stats
            .lock()
            .clone()
            .ok_or_else(|| BackendError::unavailable("history unavailable"))?;
        stats
            .get_latency_buckets(hours)
            .map_err(|e| BackendError::internal(e.to_string()))
    }

    fn run_speed_test(&self) -> Result<bool, BackendError> {
        self.run_speed_test_now()
    }

    fn new_app_alerts(&self) -> NewAppAlertsStatus {
        self.new_app_alerts_status()
    }

    fn set_new_app_alerts(&self, enabled: bool) -> Result<NewAppAlertsStatus, BackendError> {
        self.set_new_app_alerts_setting(enabled)
    }

    fn ip_names(&self) -> IpNamesStatus {
        self.ip_names_status()
    }

    fn set_ip_name(&self, ip: &str, name: &str) -> Result<IpNamesStatus, BackendError> {
        self.set_ip_name_setting(ip, name)
    }

    fn url_log(&self, query: UrlLogQuery) -> Result<UrlLogStatus, BackendError> {
        self.url_log_status(query)
    }

    fn set_url_logging(
        &self,
        change: UrlLogSettingsChange,
    ) -> Result<UrlLogSettings, BackendError> {
        self.set_url_logging_setting(change)
    }

    fn clear_url_log(&self) -> Result<bool, BackendError> {
        self.clear_url_log_setting()
    }

    fn open_connections(&self, process_id: Option<u32>) -> Vec<OpenConnection> {
        let all = self.interceptor.get_open_connections(None);
        {
            // Forget close requests for connections the engine has already dropped.
            let mut closed = self.closed_connections.lock();
            closed.retain(|requested| {
                all.iter().any(|candidate| same_connection(candidate, requested))
            });
        }
        let closed = self.closed_connections.lock();
        let mut connections: Vec<OpenConnection> = all
            .into_iter()
            .filter(|connection| process_id.is_none_or(|id| connection.process_id == id))
            .filter(|connection| !closed.iter().any(|c| same_connection(c, connection)))
            .collect();
        for connection in &mut connections {
            connection.remote_ip_name = self.ip_name_for(&connection.remote_address);
        }
        connections
    }

    fn ask_status(&self) -> AskStatus {
        self.ask_gate.status()
    }

    fn set_ask_mode(&self, enabled: bool) -> Result<AskStatus, BackendError> {
        // Not only when changes are refused: with rules.json unread, every app would be held.
        if enabled {
            if let Some(refusal) = self.state_store.ask_mode_refusal() {
                return Err(BackendError::unavailable(refusal));
            }
        }
        Ok(self.state_store.save_ask_mode(&self.ask_gate, enabled))
    }

    fn set_ask_when_metered(&self, on: bool) -> Result<AskStatus, BackendError> {
        self.ask_gate.set_ask_when_metered(on);
        Ok(self.state_store.save_ask_when_metered(&self.ask_gate, on))
    }

    fn answer_ask(&self, answer: AskAnswer) -> Result<AskStatus, BackendError> {
        // One answer at a time: two clients answering the same prompt both found it waiting.
        let _guard = self.ask_answer_lock.lock();
        let Some(prompt) = self.ask_gate.find(answer.id) else {
            return Err(BackendError::not_found("That program isn't waiting for an answer anymore."));
        };
        if answer.choice == AskChoice::AllowOnce {
            self.ask_gate.resolve(answer.id, true);
            logging::info(format!("Ask mode: {} allowed until it exits", prompt.process_name));
            return Ok(self.ask_gate.status());
        }
        if let Some(refused) = self.control_plane.changes_refused() {
            return Err(BackendError::unavailable(refused));
        }
        let rule = AskRules::rule_for(&prompt, &answer).map_err(BackendError::invalid)?;
        self.rule_engine.add_rule(rule).map_err(|e| BackendError::invalid(e.0))?;
        self.ask_gate.resolve(answer.id, false);
        // Other waiting prompts the new rule already covers (a publisher's other updaters, a
        // wildcard folder...) are answered by it too, instead of waiting on (1.3.1).
        let rule_engine = &self.rule_engine;
        self.ask_gate
            .resolve_covered(|name, path| rule_engine.has_rule_for_family(name, path, None, None));
        logging::info(format!("Ask mode: {} answered {:?}", prompt.process_name, answer.choice));
        Ok(self.ask_gate.status())
    }

    fn alert_rules(&self) -> Vec<BandwidthAlertRule> {
        self.alert_tracker.get_rules()
    }

    fn alert_rule(&self, id: Uuid) -> Option<BandwidthAlertRule> {
        self.alert_tracker.get_rule(id)
    }

    fn add_alert_rule(&self, rule: BandwidthAlertRule) -> Result<(), BackendError> {
        self.alert_tracker.add_rule(rule);
        Ok(())
    }

    fn update_alert_rule(&self, rule: BandwidthAlertRule) -> Result<(), BackendError> {
        self.alert_tracker.update_rule(rule);
        Ok(())
    }

    fn remove_alert_rule(&self, id: Uuid) {
        self.alert_tracker.remove_rule(id);
    }

    fn alert_events(&self, limit: usize) -> Vec<BandwidthAlertEvent> {
        self.alert_tracker.get_recent_events(limit)
    }

    fn plugins(&self) -> Vec<onl_core::models::PluginManifest> {
        self.plugin_manager.get_plugins()
    }

    fn reload_plugins(&self) -> Vec<onl_core::models::PluginManifest> {
        self.plugin_manager.reload()
    }

    fn verify_process(&self, process_path: &str) -> Result<ProcessVerificationInfo, BackendError> {
        Ok(self.verifier.verify_file(process_path))
    }

    fn verification_cache(&self) -> Vec<ProcessVerificationInfo> {
        self.verifier.get_cached_results()
    }

    fn geoip(&self, ip: IpAddr) -> Result<GeoIpInfo, BackendError> {
        Ok(self.geoip.resolve(ip))
    }

    fn geoip_cache(&self) -> Vec<GeoIpInfo> {
        self.geoip.get_cached_results()
    }

    fn pc_limit(&self) -> WholePcLimit {
        *self.pc_limit.read()
    }

    fn set_pc_limit(&self, limit: WholePcLimit) -> Result<WholePcLimit, BackendError> {
        if let Some(problem) = limit.problem() {
            return Err(BackendError::invalid(problem));
        }
        self.set_pc_limit_inner(|_| limit)
    }

    fn change_pc_limit(&self, change: WholePcLimitChange) -> Result<WholePcLimit, BackendError> {
        if change.is_empty() {
            return Err(BackendError::invalid(
                "invalid whole-PC limit change: give downloadBytesPerSecond, uploadBytesPerSecond, includeLan or followLine",
            ));
        }
        self.set_pc_limit_inner(|current| change.apply_to(current))
    }

    fn pause(&self, stay_paused: bool) -> Result<DiagnosticInfo, BackendError> {
        self.pause_engine(stay_paused)
    }

    fn resume(&self) -> Result<DiagnosticInfo, BackendError> {
        self.resume_engine()
    }

    fn auto_pause_config(&self) -> AutoPauseConfig {
        self.auto_pause_watcher.get_config()
    }

    fn set_auto_pause_config(
        &self,
        config: AutoPauseConfig,
    ) -> Result<AutoPauseConfig, BackendError> {
        self.set_auto_pause_config_value(config)
    }

    fn metered_networks(&self) -> MeteredNetworks {
        self.metered_networks.read().clone()
    }

    fn set_metered_networks(
        &self,
        networks: MeteredNetworks,
    ) -> Result<MeteredNetworks, BackendError> {
        self.set_metered_networks_value(networks)
    }

    fn profiles(&self) -> ProfilesSnapshot {
        let state = self.profiles.read().clone();
        let active = self.rule_engine.active_profile();
        let choice = self.profile_choice.read().clone();
        build_profiles_snapshot(&state, &active, choice, &self.rule_engine.get_all_rules())
    }

    fn create_profile(&self, raw_name: &str) -> Result<ProfilesSnapshot, BackendError> {
        let name = ProfilesState::try_normalize_name(raw_name).map_err(BackendError::invalid)?;
        {
            let _profile_guard = self.profiles_lock.lock();
            let mut next = self.profiles.read().clone_state();
            if next
                .profiles
                .iter()
                .any(|profile| profile.eq_ignore_ascii_case(&name))
            {
                return Err(BackendError::invalid(format!(
                    "Profile \"{name}\" already exists."
                )));
            }
            if next.profiles.len() >= ProfilesState::MAX_PROFILES {
                return Err(BackendError::invalid(format!(
                    "Cannot create more than {} profiles.",
                    ProfilesState::MAX_PROFILES
                )));
            }
            next.profiles.push(name);
            self.state_store
                .save_profiles(next, |saved| *self.profiles.write() = saved);
        }
        Ok(self.profiles())
    }

    fn switch_profile(&self, raw_name: &str) -> Result<ProfilesSnapshot, BackendError> {
        let name = ProfilesState::try_normalize_name(raw_name).map_err(BackendError::invalid)?;
        self.change_profiles(|next| {
            let Some(found) = find_profile(next, &name) else {
                return Err(BackendError::not_found(format!(
                    "Profile \"{name}\" does not exist."
                )));
            };
            next.active_profile = found;
            next.automatic = Some(false);
            Ok(())
        })
    }

    fn use_automatic_profile(&self) -> Result<ProfilesSnapshot, BackendError> {
        self.use_automatic_profile()
    }

    fn delete_profile(&self, raw_name: &str) -> Result<ProfilesSnapshot, BackendError> {
        let name = ProfilesState::try_normalize_name(raw_name).map_err(BackendError::invalid)?;
        if ProfilesState::is_default_name(&name) {
            return Err(BackendError::invalid(format!(
                "The {} profile cannot be deleted.",
                ProfilesState::DEFAULT_PROFILE_NAME
            )));
        }
        self.change_profiles(|next| {
            let Some(removed) = find_profile(next, &name) else {
                return Err(BackendError::not_found(format!(
                    "Profile \"{name}\" does not exist."
                )));
            };
            next.profiles.retain(|profile| profile != &removed);
            next.triggers.remove(&removed);
            next.pc_limits.remove(&removed);
            if next.active_profile.eq_ignore_ascii_case(&removed) {
                next.active_profile = ProfilesState::DEFAULT_PROFILE_NAME.to_string();
                next.automatic = Some(true);
            }
            Ok(())
        })
    }

    fn set_profile_triggers(
        &self,
        raw_name: &str,
        json: &str,
    ) -> Result<ProfilesSnapshot, BackendError> {
        let name = ProfilesState::try_normalize_name(raw_name).map_err(BackendError::invalid)?;
        self.change_profiles(|next| {
            let Some(found) = find_profile(next, &name) else {
                return Err(BackendError::not_found(format!(
                    "Profile \"{name}\" does not exist."
                )));
            };
            let current = next.triggers_of(&found);
            let triggers = ProfileTriggers::apply(json, &current).map_err(BackendError::invalid)?;
            next.triggers.insert(found, triggers);
            Ok(())
        })
    }

    fn set_profile_pc_limit(
        &self,
        raw_name: &str,
        limit: Option<WholePcLimit>,
    ) -> Result<ProfilesSnapshot, BackendError> {
        let name = ProfilesState::try_normalize_name(raw_name).map_err(BackendError::invalid)?;
        if let Some(problem) = limit.and_then(|limit| limit.problem()) {
            return Err(BackendError::invalid(problem));
        }
        self.change_profiles(|next| {
            let Some(found) = find_profile(next, &name) else {
                return Err(BackendError::not_found(format!(
                    "Profile \"{name}\" does not exist."
                )));
            };
            match limit {
                None => {
                    next.pc_limits.remove(&found);
                }
                Some(limit) => {
                    next.pc_limits.insert(found, limit);
                }
            }
            Ok(())
        })
    }

    fn active_profile(&self) -> String {
        self.rule_engine.active_profile()
    }

    fn pc_limit_suggestion(&self) -> Result<PcLimitSuggestion, BackendError> {
        let stats = self
            .stats
            .lock()
            .clone()
            .ok_or_else(|| BackendError::unavailable("stats unavailable"))?;
        stats
            .suggest_pc_limit()
            .map_err(|e| BackendError::internal(e.to_string()))
    }

    fn has_virus_total_key_settings(&self) -> bool {
        true
    }

    fn set_virus_total_key(&self, key: Option<&str>) -> Result<String, BackendError> {
        match self.virus_total_keys.set(key) {
            Ok(message) => Ok(message),
            Err(VirusTotalKeyError::Invalid(message)) => Err(BackendError::invalid(message)),
            Err(VirusTotalKeyError::Storage(message)) => Err(BackendError::unavailable(format!(
                "couldn't save the key: {message}"
            ))),
        }
    }

    fn clear_virus_total_key(&self) -> Result<String, BackendError> {
        match self.virus_total_keys.clear() {
            Ok(message) => Ok(message),
            Err(VirusTotalKeyError::Invalid(message)) => Err(BackendError::invalid(message)),
            Err(VirusTotalKeyError::Storage(message)) => Err(BackendError::unavailable(format!(
                "couldn't remove the key: {message}"
            ))),
        }
    }

    fn has_api_key_settings(&self) -> bool {
        true
    }

    fn set_api_key(&self, key: Option<&str>) -> Result<String, BackendError> {
        match self.api_keys.set(key) {
            Ok(message) => Ok(message),
            Err(ApiKeyError::Invalid(message)) => Err(BackendError::invalid(message)),
            Err(ApiKeyError::Storage(message)) => {
                Err(BackendError::unavailable(format!("couldn't save the key: {message}")))
            }
        }
    }

    fn clear_api_key(&self) -> Result<String, BackendError> {
        match self.api_keys.clear() {
            Ok(message) => Ok(message),
            Err(ApiKeyError::Invalid(message)) => Err(BackendError::invalid(message)),
            Err(ApiKeyError::Storage(message)) => {
                Err(BackendError::unavailable(format!("couldn't remove the key: {message}")))
            }
        }
    }

    fn api_key_list(&self) -> Result<ApiKeyList, BackendError> {
        Ok(self.api_keys.list())
    }

    fn create_api_key(&self, name: Option<&str>, key: Option<&str>) -> Result<String, BackendError> {
        match self.api_keys.create(name, key) {
            Ok(message) => Ok(message),
            Err(ApiKeyError::Invalid(message)) => Err(BackendError::invalid(message)),
            Err(ApiKeyError::Storage(message)) => {
                Err(BackendError::unavailable(format!("couldn't save the key: {message}")))
            }
        }
    }

    fn revoke_api_key(&self, id_or_name: &str) -> Result<String, BackendError> {
        match self.api_keys.revoke(id_or_name) {
            Ok(message) => Ok(message),
            Err(ApiKeyError::Invalid(message)) => Err(BackendError::invalid(message)),
            Err(ApiKeyError::Storage(message)) => {
                Err(BackendError::unavailable(format!("couldn't remove the key: {message}")))
            }
        }
    }

    fn port_owners(&self, port: Option<u16>) -> Result<Vec<onl_core::models::PortOwner>, BackendError> {
        let sockets = onl_engine::interception::os_socket_table::read()
            .map_err(|error| BackendError::unavailable(error))?;
        let mut owners: Vec<onl_core::models::PortOwner> = sockets
            .into_iter()
            .filter(|socket| port.is_none_or(|wanted| socket.local_port == wanted))
            .map(|socket| {
                let (name, path) = onl_engine::monitoring::process_image::identify(socket.process_id);
                let process_name = if name.trim().is_empty() {
                    if socket.process_id == 0 {
                        "System Idle Process".to_string()
                    } else {
                        format!("PID-{}", socket.process_id)
                    }
                } else {
                    name
                };
                onl_core::models::PortOwner {
                    protocol: match socket.protocol {
                        onl_core::models::TransportProtocol::Tcp => "Tcp".to_string(),
                        onl_core::models::TransportProtocol::Udp => "Udp".to_string(),
                        _ => "Other".to_string(),
                    },
                    local_address: socket.local_address.to_string(),
                    local_port: socket.local_port,
                    process_id: socket.process_id,
                    process_name,
                    process_path: path,
                }
            })
            .collect();
        owners.sort_by(|a, b| {
            a.local_port
                .cmp(&b.local_port)
                .then_with(|| a.protocol.cmp(&b.protocol))
                .then_with(|| a.local_address.cmp(&b.local_address))
                .then_with(|| a.process_name.to_ascii_lowercase().cmp(&b.process_name.to_ascii_lowercase()))
                .then_with(|| a.process_id.cmp(&b.process_id))
        });
        Ok(owners)
    }

    fn changes_refused(&self) -> Option<String> {
        self.control_plane.changes_refused()
    }

    fn save_problems(&self) -> Option<&crate::control::SaveProblems> {
        Some(self.control_plane.save_problems())
    }

    fn validate_rules_import(&self, json: &str) -> Result<(), BackendError> {
        // A fresh engine checks the whole list without touching the live rules, as the
        // original's check-only import does before a restore changes anything.
        let scratch = RuleEngine::new();
        scratch
            .import_rules(json, true)
            .map_err(|e| BackendError::invalid(e.0))
    }

    fn close_connection(&self, connection: &OpenConnection) -> Result<bool, BackendError> {
        if !self.prerequisites_met {
            return Err(BackendError::unavailable("engine control unavailable"));
        }
        let open = self.interceptor.get_open_connections(None);
        if !open.iter().any(|candidate| same_connection(candidate, connection)) {
            return Ok(false);
        }
        // Close it for real (Windows closes its TCB so both ends stop); the flow is forgotten.
        self.interceptor.close_connection(connection);
        let mut closed = self.closed_connections.lock();
        if !closed.iter().any(|existing| same_connection(existing, connection)) {
            closed.push(connection.clone());
        }
        Ok(true)
    }

    fn history_retention(&self) -> HistoryRetentionStatus {
        let kept = *self.history_retention.read();
        HistoryRetentionStatus {
            hourly_days: kept.hourly_days,
            daily_days: kept.daily_days,
            next_cleanup_at: *self.next_cleanup_at.lock(),
            last_cleanup_at: *self.last_cleanup_at.lock(),
            previous: None,
        }
    }

    fn change_history_retention(
        &self,
        change: HistoryRetentionChange,
    ) -> Result<HistoryRetentionStatus, BackendError> {
        if let Some(refused) = self.control_plane.changes_refused() {
            return Err(BackendError::unavailable(refused));
        }
        let before = self.state_store.update_history_retention(
            || *self.history_retention.read(),
            change,
            |kept| {
                *self.history_retention.write() = kept;
            },
        ).map_err(BackendError::invalid)?;
        let mut status = self.history_retention();
        status.previous = Some(before);
        Ok(status)
    }

    fn backup(&self) -> Result<serde_json::Value, BackendError> {
        if let Some(refused) = self.control_plane.changes_refused() {
            return Err(BackendError::unavailable(refused));
        }
        if let Some(path) = self.state_store.unread_file() {
            return Err(BackendError::unavailable(format!(
                "{} didn't load, so a backup would leave out what's in it. Fix the file and restart the OpenNetLimit-RS service first.",
                path.display()
            )));
        }
        let rules = self.rules();
        let backup = SetupBackup {
            version: crate::storage::setup_backup::CURRENT_VERSION,
            rules: Some(rules),
            alerts: Some(self.alert_rules()),
            profiles: Some(
                serde_json::to_value(&*self.profiles.read()).unwrap_or(serde_json::Value::Null),
            ),
            pc_limit: Some(self.pc_limit()),
            auto_pause: Some(
                serde_json::to_value(self.auto_pause_watcher.get_config())
                    .unwrap_or(serde_json::Value::Null),
            ),
            ask_mode: Some(self.state_store.saved_ask_mode()),
            metered_networks: Some(
                serde_json::to_value(&*self.metered_networks.read())
                    .unwrap_or(serde_json::Value::Null),
            ),
        };
        Ok(backup.to_json())
    }

    fn restore(&self, json: &str, preview: bool) -> Result<RestoreResult, BackendError> {
        let backup = SetupBackup::parse(json).map_err(BackendError::invalid)?;
        if backup.rules.is_none()
            && backup.ask_mode.as_ref().is_some_and(|ask| ask.enabled)
        {
            if let Some(refused) = self.state_store.ask_mode_refusal() {
                return Err(BackendError::unavailable(refused));
            }
        }
        if let Some(refused) = self.control_plane.changes_refused() {
            return Err(BackendError::unavailable(refused));
        }
        let current = SetupBackup {
            version: crate::storage::setup_backup::CURRENT_VERSION,
            rules: Some(self.rules()),
            alerts: Some(self.alert_rules()),
            profiles: Some(
                serde_json::to_value(&*self.profiles.read()).unwrap_or(serde_json::Value::Null),
            ),
            pc_limit: Some(self.pc_limit()),
            auto_pause: Some(
                serde_json::to_value(self.auto_pause_watcher.get_config())
                    .unwrap_or(serde_json::Value::Null),
            ),
            ask_mode: Some(self.state_store.saved_ask_mode()),
            metered_networks: Some(
                serde_json::to_value(&*self.metered_networks.read())
                    .unwrap_or(serde_json::Value::Null),
            ),
        };
        let before = current.counts_over(&current);
        if let Some(rules) = &backup.rules {
            let text = serde_json::to_string(rules).map_err(|e| BackendError::internal(e.to_string()))?;
            if preview {
                self.validate_rules_import(&text)?;
            }
        }
        let after = backup.counts_over(&current);
        let result = RestoreResult { preview, before, after };
        if preview {
            return Ok(result);
        }
        // Rules first: the engine checks them all before it changes one.
        if let Some(rules) = &backup.rules {
            let text = serde_json::to_string(rules).map_err(|e| BackendError::internal(e.to_string()))?;
            self.import_rules(&text, true)?;
        }
        if let Some(alerts) = backup.alerts {
            let current_alerts = self.alert_rules();
            for alert in &current_alerts {
                self.alert_tracker.remove_rule(alert.id);
            }
            for alert in alerts {
                self.alert_tracker.add_rule(alert);
            }
        }
        if let Some(metered) = backup.metered_networks {
            let parsed = MeteredNetworks::parse(&metered.to_string())
                .map_err(BackendError::invalid)?;
            self.set_metered_networks_value(parsed)?;
        }
        if let Some(limit) = backup.pc_limit {
            self.set_pc_limit(limit)?;
        }
        if let Some(profiles) = backup.profiles {
            let parsed = ProfilesState::try_parse_json(&profiles.to_string())
                .map_err(BackendError::invalid)?;
            self.change_profiles(|next| {
                next.active_profile = parsed.active_profile.clone();
                next.profiles = parsed.profiles.clone();
                next.automatic = parsed.automatic;
                next.triggers = parsed.triggers.clone();
                next.pc_limits = parsed.pc_limits.clone();
                Ok(())
            })?;
        }
        if let Some(ask) = backup.ask_mode {
            self.state_store.save_ask_mode_file(&self.ask_gate, ask);
        }
        if let Some(auto_pause) = backup.auto_pause {
            let parsed = AutoPauseConfig::parse_json(&auto_pause.to_string())
                .map_err(BackendError::invalid)?;
            self.set_auto_pause_config_value(parsed)?;
        }
        logging::info(format!(
            "Restored a backup: {} rules, {} alerts and {} profiles are in force",
            result.after.rules, result.after.alerts, result.after.profiles
        ));
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onl_core::models::{RuleAction, RuleDirection, TrafficScope};

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("onl_host_{tag}_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn host(tag: &str) -> (Arc<EngineHost>, PathBuf) {
        let dir = temp_dir(tag);
        let host = EngineHost::with_admin(dir.clone(), true);
        host.load_state();
        (host, dir)
    }

    fn limit_rule(name: &str) -> BandwidthRule {
        let mut rule = BandwidthRule::default();
        rule.name = name.to_string();
        rule.process_name = Some(name.to_string());
        rule.action = RuleAction::Limit;
        rule.direction = RuleDirection::Both;
        rule.download_bytes_per_second = 50_000;
        rule
    }

    #[test]
    fn add_update_remove_rule_persists_and_reconciles() {
        let (host, dir) = host("rules");
        let added = host.add_rule(limit_rule("steam")).unwrap();
        assert_eq!(host.rules().len(), 1);
        let rules_file = dir.join("rules.json");
        assert!(rules_file.exists(), "rules.json is saved on every change");
        let saved = std::fs::read_to_string(&rules_file).unwrap();
        assert!(saved.contains("\"processName\": \"steam\""), "{saved}");

        let mut changed = added.clone();
        changed.download_bytes_per_second = 12_345;
        assert!(host.update_rule(changed.clone()).unwrap());
        assert_eq!(host.rule(added.id).unwrap().download_bytes_per_second, 12_345);

        // Updating a missing rule reports false and adds nothing.
        let mut ghost = limit_rule("ghost");
        ghost.id = Uuid::new_v4();
        assert!(!host.update_rule(ghost).unwrap());
        assert_eq!(host.rules().len(), 1);

        // Invalid rules come back as invalid-request errors with the engine's message.
        let mut bad = limit_rule("bad");
        bad.download_bytes_per_second = -1;
        let error = host.add_rule(bad).unwrap_err();
        assert!(error.message.contains("cannot be negative"), "{}", error.message);

        // Import replaces and persists; export reads back.
        let json = r#"[{"name":"zoom","processName":"zoom","downloadBytesPerSecond":1000}]"#;
        host.import_rules(json, true).unwrap();
        assert_eq!(host.rules().len(), 1);
        assert_eq!(host.rules()[0].process_name.as_deref(), Some("zoom"));
        let exported = host.export_rules().unwrap();
        assert!(exported.contains("zoom"));

        // Removing persists the empty list.
        host.remove_rule(host.rules()[0].id);
        assert!(host.rules().is_empty());
        let saved = std::fs::read_to_string(&rules_file).unwrap();
        assert!(saved.contains("\"rules\": []"), "{saved}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rules_survive_a_restart() {
        let dir = temp_dir("restart");
        let host = EngineHost::with_admin(dir.clone(), true);
        host.load_state();
        host.add_rule(limit_rule("steam")).unwrap();
        host.shutdown();

        let host2 = EngineHost::with_admin(dir.clone(), true);
        host2.load_state();
        let rules = host2.rules();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].process_name.as_deref(), Some("steam"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn whole_pc_limit_round_trips_and_reaches_the_rate_limiter() {
        let (host, dir) = host("pclimit");
        assert!(host.pc_limit().is_off());
        let limit = WholePcLimit {
            download_bytes_per_second: 1_000_000,
            upload_bytes_per_second: 0,
            include_lan: false,
                follow_line: false,
};
        assert_eq!(host.set_pc_limit(limit).unwrap(), limit);
        assert_eq!(host.pc_limit(), limit);
        assert_eq!(host.rate_limiter.pc_limit(), Some(limit));
        assert!(dir.join("pc-limit.json").exists());
        // The control-plane mirror registered by the host sees the same limit and diagnostics.
        assert_eq!(host.control_plane.get_pc_limit(), limit);
        assert_eq!(host.control_plane.get_diagnostics().protocol_version, 1);
        assert!(host.control_plane.get_diagnostics().changes_refused.is_none());

        let changed = host
            .change_pc_limit(WholePcLimitChange {
                download_bytes_per_second: None,
                upload_bytes_per_second: Some(250),
                include_lan: Some(true),
                        follow_line: None,
})
            .unwrap();
        assert_eq!(changed.download_bytes_per_second, 1_000_000);
        assert_eq!(changed.upload_bytes_per_second, 250);
        assert!(changed.include_lan);

        let negative = WholePcLimit {
            download_bytes_per_second: -1,
            upload_bytes_per_second: 0,
            include_lan: false,
                follow_line: false,
};
        assert!(host.set_pc_limit(negative).unwrap_err().message.contains("negative"));
        assert_eq!(host.pc_limit(), changed);

        let empty = WholePcLimitChange::default();
        assert!(host.change_pc_limit(empty).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn alerts_persist_through_the_host() {
        let (host, dir) = host("alerts");
        let mut rule = BandwidthAlertRule::default();
        rule.name = "Big".into();
        rule.process_name = Some("steam".into());
        rule.threshold_bytes_per_second = 2048;
        host.add_alert_rule(rule).unwrap();
        assert_eq!(host.alert_rules().len(), 1);
        assert!(dir.join("alerts.json").exists());
        let id = host.alert_rules()[0].id;
        host.remove_alert_rule(id);
        assert!(host.alert_rules().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ask_mode_and_unknown_answers() {
        let (host, dir) = host("ask");
        assert!(!host.ask_status().enabled);
        let status = host.set_ask_mode(true).unwrap();
        assert!(status.enabled);
        assert!(dir.join("ask-mode.json").exists());
        let missing = host.answer_ask(AskAnswer {
            id: Uuid::new_v4(),
            choice: AskChoice::Allow,
            ..Default::default()
        });
        assert_eq!(missing.unwrap_err().kind, crate::backend::BackendErrorKind::NotFound);
        let status = host.set_ask_mode(false).unwrap();
        assert!(!status.enabled);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn diagnostics_report_lifecycle_state() {
        let (host, dir) = host("diag");
        let diag = host.diagnostics();
        assert_eq!(diag.protocol_version, 1);
        assert!(!diag.running, "interceptor isn't started by load_state");
        assert!(!diag.paused);
        assert!(!diag.stay_paused);
        assert!(diag.engine_error.is_none());
        assert!(diag.changes_refused.is_none());
        assert_eq!(diag.active_flows, 0);
        // A Block/Limit rule that is active counts among the active rules.
        host.add_rule(limit_rule("steam")).unwrap();
        assert_eq!(host.diagnostics().active_rules, 1);
        // Without administrator rights the host refuses changes and says why.
        let dir2 = temp_dir("diag_nonadmin");
        let host2 = EngineHost::with_admin(dir2.clone(), false);
        host2.load_state_for_non_admin_test();
        let diag2 = host2.diagnostics();
        assert!(diag2.changes_refused.as_deref().unwrap().contains("isn't running as administrator"));
        assert!(diag2.engine_error.is_some());
        assert!(!host2.prerequisites_met());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn backend_round_trips_exported_rules_and_snapshot() {
        let (host, dir) = host("misc");
        host.add_rule(limit_rule("steam")).unwrap();
        assert_eq!(host.group_names().len(), 0);
        assert!(host.rules_by_group("none").is_empty());
        let snapshot = host.snapshot();
        assert_eq!(snapshot.processes.len(), 0);
        assert!(host.verify_process("Z:\\does\\not\\exist.exe").is_ok());
        // Loopback isn't a valid config key: the API-key error surfaces as invalid.
        assert!(host.set_api_key(Some("short")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pc_limit_survives_a_restart_and_reaches_the_new_rate_limiter() {
        let dir = temp_dir("pclimit_restart");
        let host = EngineHost::with_admin(dir.clone(), true);
        host.load_state();
        let limit = WholePcLimit {
            download_bytes_per_second: 4096,
            upload_bytes_per_second: 1024,
            include_lan: true,
                follow_line: false,
};
        host.set_pc_limit(limit).unwrap();
        host.shutdown();

        let host2 = EngineHost::with_admin(dir.clone(), true);
        host2.load_state();
        assert_eq!(host2.pc_limit(), limit);
        assert_eq!(host2.rate_limiter.pc_limit(), Some(limit));
        assert!(host2.diagnostics().paused == false);
        host2.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn alert_updates_persist_through_the_rules_changed_callback() {
        let (host, dir) = host("alerts_update");
        let mut rule = BandwidthAlertRule::default();
        rule.name = "Original".into();
        rule.process_name = Some("steam".into());
        rule.threshold_bytes_per_second = 1024;
        host.add_alert_rule(rule.clone()).unwrap();
        rule.name = "Renamed".into();
        rule.threshold_bytes_per_second = 4096;
        host.update_alert_rule(rule).unwrap();
        let saved = std::fs::read_to_string(dir.join("alerts.json")).unwrap();
        assert!(saved.contains("Renamed"), "{saved}");
        assert!(saved.contains("4096"), "{saved}");
        host.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stats_backend_reads_the_recorded_history() {
        let (host, dir) = host("stats_backend");
        let db = Arc::new(TrafficStatsDb::new(host.state_store.stats_db_path()).unwrap());
        let mut usage = onl_core::models::TrafficUsageDelta::default();
        usage.processes.push(onl_core::models::ProcessUsageDelta {
            process_id: 1,
            process_name: "steam".into(),
            bytes_received: 4096,
            bytes_sent: 1024,
                local_bytes_received: 0,
local_bytes_sent: 0,
repeated_bytes_received: 0,
repeated_bytes_sent: 0,
});
        db.record_usage(&usage).unwrap();
        *host.stats.lock() = Some(db.clone());
        let hourly = host.stats_hourly(Some("steam"), 1).unwrap();
        assert_eq!(hourly.len(), 1);
        assert_eq!(hourly[0].bytes_received, 4096);
        let top = host.stats_top(1, 20).unwrap();
        assert_eq!(top.len(), 1);
        assert_eq!(top[0].process_name, "steam");
        assert_eq!(host.stats_daily(Some("steam"), 1).unwrap().len(), 1);
        db.dispose();
        *host.stats.lock() = None;
        assert_eq!(host.stats_top(1, 20).unwrap_err().message, "stats unavailable");
        host.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_admin_pause_and_resume_are_noops_that_report_status() {
        let dir = temp_dir("nonadmin_pause");
        let host = EngineHost::with_admin(dir.clone(), false);
        let before = host.pause(false).unwrap();
        assert!(!before.paused);
        assert!(!before.running);
        let after = host.resume().unwrap();
        assert!(!after.paused);
        assert!(!after.running);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn retry_clearing_stay_paused_removes_the_marker() {
        let (host, dir) = host("stay_retry");
        host.state_store.set_stay_paused_marker(true);
        host.stay_paused.store(true, Ordering::SeqCst);
        assert!(host.state_store.stay_paused_marker_exists());
        host.retry_clearing_stay_paused();
        assert!(!host.state_store.stay_paused_marker_exists());
        assert!(!host.stay_paused.load(Ordering::SeqCst));
        host.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn http_call(address: std::net::SocketAddr, request: &str) -> String {
        use std::io::{Read, Write};
        let mut stream = std::net::TcpStream::connect(address).expect("connect to REST listener");
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        let _ = stream.read_to_string(&mut response);
        response
    }

    #[test]
    fn non_admin_start_refuses_changes_keeps_error_and_brings_up_pipe_and_rest() {
        let dir = temp_dir("nonadmin_start");
        // A saved rule must not be loaded without administrator rights.
        std::fs::write(
            dir.join("rules.json"),
            r#"{"version":1,"rules":[{"id":"11111111-1111-4111-8111-111111111111","processName":"steam"}]}"#,
        )
        .unwrap();
        let options = crate::api::RestApiOptions::create(
            Some("http://127.0.0.1:0/"),
            None,
            false,
            false,
        );
        let host = EngineHost::with_admin_and_options(dir.clone(), false, options);
        let pipe_name = format!("OpenNetLimit-host-test-{}", Uuid::new_v4().simple());
        host.with_pipe_name(pipe_name.clone());
        host.start();

        let diag = host.diagnostics();
        assert!(diag.changes_refused.as_deref().unwrap().contains("isn't running as administrator"));
        assert_eq!(
            diag.engine_error.as_deref(),
            Some("The service isn't running with administrator rights.")
        );
        assert!(!diag.running);
        assert!(!diag.paused);
        assert!(host.rules().is_empty(), "saved rules are not loaded without admin");
        assert!(!dir.join("traffic.db").exists(), "maintenance is not started without admin");
        assert!(dir.join("last-error.txt").exists());
        assert!(host.state_store.last_errors().iter().any(|(source, line)| {
            source == "engine" && line.contains("Service not running as administrator")
        }));

        // Both front ends came up even though the engine didn't.
        assert!(host.pipe_handle.lock().is_some(), "pipe server started");
        let rest_address = host
            .rest_handle
            .lock()
            .as_ref()
            .expect("REST server started")
            .local_addr()
            .expect("REST address");
        let response = http_call(
            rest_address,
            "GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
        assert!(response.contains("\"running\":false"), "{response}");
        assert!(
            response.contains("isn't running as administrator"),
            "{response}"
        );
        assert!(response.contains("The service isn't running with administrator rights."));

        // Changes are refused with 503 even with a configured key.
        let response = http_call(
            rest_address,
            "POST /api/v1/rules HTTP/1.1\r\nHost: localhost\r\nContent-Length: 31\r\n\r\n{\"processName\":\"notallowed123456\"}",
        );
        // Without an API key configured the first refusal is "api key not configured".
        assert!(response.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{response}");
        assert!(host.rules().is_empty());

        host.shutdown();
        assert!(host.pipe_handle.lock().is_none());
        assert!(host.rest_handle.lock().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_admin_host_serves_mcp_on_rest_listener_with_loopback_exemption() {
        let dir = temp_dir("mcp_rest");
        let options = crate::api::RestApiOptions::create(
            Some("http://127.0.0.1:0/"),
            None,
            false,
            false,
        );
        let host = EngineHost::with_admin_and_options(dir.clone(), false, options);
        let pipe_name = format!("OpenNetLimit-mcp-test-{}", Uuid::new_v4().simple());
        host.with_pipe_name(pipe_name);
        host.start();
        let rest_address = host
            .rest_handle
            .lock()
            .as_ref()
            .expect("REST server started")
            .local_addr()
            .expect("REST address");

        let post = |message: &str, extra_headers: &str| -> String {
            format!(
                "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{message}",
                message.len()
            )
        };

        // Legacy initialize: loopback needs no token, even though this non-admin host refuses
        // changes on the REST API.
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#;
        let response = http_call(rest_address, &post(body, ""));
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
        assert!(response.contains("\"protocolVersion\":\"2025-11-25\""), "{response}");
        assert!(response.contains("\"name\":\"opennetlimit\""), "{response}");

        // tools/list over MCP works without a key or elevation (loopback exemption).
        let body = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#;
        let response = http_call(rest_address, &post(body, ""));
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
        assert!(response.contains("\"get_status\""), "{response}");

        // A write tool on a non-admin host comes back as a tool error with the reason.
        let body = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"add_rule","arguments":{"processName":"steam","downloadKBps":1024}}}"#;
        let response = http_call(rest_address, &post(body, ""));
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
        assert!(response.contains("\"isError\":true"), "{response}");
        assert!(response.contains("isn't running as administrator"), "{response}");

        // Modern request without the mirrored headers: 400 HeaderMismatch (the headers from
        // the TCP connection reached the router).
        let body = r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_status","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#;
        let response = http_call(rest_address, &post(body, ""));
        assert!(response.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{response}");
        assert!(response.contains("\"code\":-32020"), "{response}");
        // With the headers: 200 and a complete modern result.
        let headers = "MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: get_status\r\n";
        let response = http_call(rest_address, &post(body, headers));
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
        assert!(response.contains("\"resultType\":\"complete\""), "{response}");
        assert!(response.contains("\"isError\":false"), "{response}");

        // Notifications get 202 Accepted with no body.
        let body = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let response = http_call(rest_address, &post(body, ""));
        assert!(response.starts_with("HTTP/1.1 202 Accepted\r\n"), "{response}");
        assert!(response.ends_with("\r\n\r\n"), "{response}");

        host.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn profiles_activate_rules_limits_and_triggers_and_survive_restart() {
        let dir = temp_dir("profiles_host");
        let host = EngineHost::with_admin(dir.clone(), true);
        host.load_state();

        let mut gaming = limit_rule("steam");
        gaming.name = "Gaming Steam".into();
        gaming.profile_name = Some("Gaming".into());
        gaming.download_bytes_per_second = 262_144;
        host.add_rule(gaming).unwrap();
        assert!(host.rule_engine.find_matching_rule("steam", None, None).is_none());

        let created = host.create_profile("Gaming").unwrap();
        assert_eq!(created.profiles.len(), 2);
        let gaming_summary = created.profiles.iter().find(|p| p.name == "Gaming").unwrap();
        assert_eq!(gaming_summary.rule_count, 1);
        assert!(host.create_profile("gaming").unwrap_err().message.contains("already exists"));

        let base = WholePcLimit { download_bytes_per_second: 5_000_000, upload_bytes_per_second: 0, include_lan: false, follow_line: false };
        host.set_pc_limit(base).unwrap();
        let profile_limit = WholePcLimit { download_bytes_per_second: 1_048_576, upload_bytes_per_second: 0, include_lan: true, follow_line: false };
        host.set_profile_pc_limit("Gaming", Some(profile_limit)).unwrap();
        assert_eq!(host.rate_limiter.pc_limit(), Some(base));

        let switched = host.switch_profile("Gaming").unwrap();
        assert_eq!(switched.active_profile, "Gaming");
        assert_eq!(host.rule_engine.active_profile(), "Gaming");
        assert_eq!(host.rate_limiter.pc_limit(), Some(profile_limit));
        assert!(host.rule_engine.find_matching_rule("steam", None, None).is_some());
        assert_eq!(host.diagnostics().active_profile, "Gaming");
        assert_eq!(host.diagnostics().active_rules, 1);

        // Changing the usual limit behind the active profile's own keeps the profile's own in force.
        host.set_pc_limit(WholePcLimit { download_bytes_per_second: 3_000_000, upload_bytes_per_second: 0, include_lan: false, follow_line: false }).unwrap();
        assert_eq!(host.rate_limiter.pc_limit(), Some(profile_limit));
        host.switch_profile("Default").unwrap();
        assert_eq!(host.rate_limiter.pc_limit().unwrap().download_bytes_per_second, 3_000_000);
        assert!(host.rule_engine.find_matching_rule("steam", None, None).is_none());
        assert_eq!(host.pc_limit().download_bytes_per_second, 3_000_000);

        // Triggers switch automatically and a hand pick stays until automatic is asked for again.
        let running = Arc::new(Mutex::new(Vec::<String>::new()));
        let r = running.clone();
        host.set_auto_pause_process_source(move || r.lock().clone());
        host.set_profile_triggers(
            "Gaming",
            r#"{"programs":["steam.exe"],"networks":["Office"]}"#,
        )
        .unwrap();
        host.switch_profile("Default").unwrap();
        host.use_automatic_profile().unwrap();
        running.lock().push("Steam".into());
        host.evaluate_profile();
        assert_eq!(host.rule_engine.active_profile(), "Gaming");
        assert_eq!(host.diagnostics().profile_choice.as_ref().unwrap().by, onl_core::models::ProfileChooser::Program);
        running.lock().clear();
        host.evaluate_profile();
        assert_eq!(host.rule_engine.active_profile(), "Default");

        // Deleting Default is refused; deleting the active profile resets to Default.
        assert!(host.delete_profile("Default").unwrap_err().message.contains("cannot be deleted"));
        host.switch_profile("Gaming").unwrap();
        let deleted = host.delete_profile("Gaming").unwrap();
        assert_eq!(deleted.active_profile, "Default");
        assert_eq!(host.rule_engine.active_profile(), "Default");
        host.shutdown();

        // Profiles, triggers and limits persist across a restart.
        let host2 = EngineHost::with_admin(dir.clone(), true);
        host2.load_state();
        let restored = host2.profiles();
        assert_eq!(restored.profiles.len(), 1);
        assert_eq!(host2.pc_limit().download_bytes_per_second, 3_000_000);
        host2.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_pause_pauses_and_resumes_with_a_distinct_trigger() {
        let dir = temp_dir("autopause_host");
        let host = EngineHost::with_admin(dir.clone(), true);
        host.load_state();
        let running = Arc::new(Mutex::new(Vec::<String>::new()));
        let r = running.clone();
        host.set_auto_pause_process_source(move || r.lock().clone());
        let saved = host
            .set_auto_pause_config(AutoPauseConfig {
                enabled: true,
                processes: vec!["vgc.exe".into(), "cod".into()],
            })
            .unwrap();
        assert_eq!(saved.processes, vec!["vgc", "cod"]);
        assert!(dir.join("auto-pause.json").exists());
        assert!(!host.diagnostics().paused);

        running.lock().push("COD".into());
        host.evaluate_auto_pause();
        let paused = host.diagnostics();
        assert!(paused.paused);
        assert!(!paused.running);
        assert_eq!(paused.auto_paused_by_process.as_deref(), Some("cod"));
        assert!(!paused.stay_paused);

        // Switching to another watched process only updates the label.
        running.lock().clear();
        running.lock().push("vgc".into());
        host.evaluate_auto_pause();
        assert_eq!(host.diagnostics().auto_paused_by_process.as_deref(), Some("vgc"));

        // All watched processes exit: the resume clears the trigger even when the driver
        // can't start in this test environment, so the loop doesn't keep retrying.
        running.lock().clear();
        host.evaluate_auto_pause();
        let after_failed_resume = host.diagnostics();
        assert!(after_failed_resume.paused);
        assert!(after_failed_resume.auto_paused_by_process.is_none());
        assert!(after_failed_resume.engine_error.is_some());

        // A manual stay-paused pause is never auto-resumed.
        host.pause(true).unwrap();
        assert!(host.diagnostics().stay_paused);
        assert!(host.diagnostics().auto_paused_by_process.is_none());
        host.evaluate_auto_pause();
        assert!(host.diagnostics().paused);
        assert!(host.diagnostics().stay_paused);
        host.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn metered_networks_change_the_network_state_and_survive_restart() {
        let dir = temp_dir("metered_host");
        let host = EngineHost::with_admin(dir.clone(), true);
        host.load_state();
        let saved = host
            .set_metered_networks(MeteredNetworks { names: vec!["My phone".into()] })
            .unwrap();
        assert_eq!(saved.names, vec!["My phone"]);
        assert!(dir.join("metered-networks.json").exists());
        let state = NetworkState {
            metered: false,
            metered_by_user: None,
            network_names: vec!["my phone".into()],
        };
        let applied = saved.apply_to(Some(state)).unwrap();
        assert!(applied.metered);
        assert_eq!(applied.metered_by_user.as_deref(), Some("My phone"));
        host.shutdown();
        let host2 = EngineHost::with_admin(dir.clone(), true);
        host2.load_state();
        assert_eq!(host2.metered_networks().names, vec!["My phone"]);
        host2.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pc_limit_suggestion_and_virus_total_status_from_host() {
        let dir = temp_dir("suggest_host");
        let host = EngineHost::with_admin(dir.clone(), true);
        let db = Arc::new(TrafficStatsDb::new(host.state_store.stats_db_path()).unwrap());
        let usage = onl_core::models::TrafficUsageDelta {
            line_download_bytes_per_second: 2_000_000,
            line_upload_bytes_per_second: 400_000,
            ..Default::default()
        };
        db.record_usage(&usage).unwrap();
        *host.stats.lock() = Some(db.clone());
        let suggestion = host.pc_limit_suggestion().unwrap();
        assert_eq!(suggestion.highest_download_bytes_per_second, 2_000_000);
        assert_eq!(suggestion.download_bytes_per_second, 1_800_000);
        assert_eq!(suggestion.upload_bytes_per_second, 360_000);
        let diag = host.diagnostics();
        assert!(!diag.virus_total_configured);
        assert!(!diag.virus_total_key_saved);
        db.dispose();
        *host.stats.lock() = None;
        assert_eq!(host.pc_limit_suggestion().unwrap_err().message, "stats unavailable");
        host.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quality_settings_load_save_validate_and_update_the_ping_target() {
        let dir = temp_dir("quality_host");
        let host = EngineHost::with_admin(dir.clone(), true);
        let status = host.quality_status();
        assert!(!status.settings.latency_monitoring);
        assert_eq!(status.effective_ping_target.as_deref(), Some("8.8.8.8 or 9.9.9.9"));
        let updated = host
            .set_quality_settings(QualitySettingsChange {
                latency_monitoring: Some(true),
                ping_target: Some(" 8.8.4.4 ".into()),
                ..Default::default()
            })
            .unwrap();
        assert!(updated.settings.latency_monitoring);
        assert_eq!(updated.settings.ping_target.as_deref(), Some("8.8.4.4"));
        assert_eq!(host.ping_target.override_ip().unwrap().to_string(), "8.8.4.4");
        assert_eq!(updated.effective_ping_target.as_deref(), Some("8.8.4.4"));
        let saved = std::fs::read_to_string(dir.join("quality.json")).unwrap();
        assert!(saved.contains("\"pingTarget\": \"8.8.4.4\""), "{saved}");
        assert!(host
            .set_quality_settings(QualitySettingsChange {
                ping_target: Some("google.com".into()),
                ..Default::default()
            })
            .is_err());
        assert_eq!(host.quality_status().settings.ping_target.as_deref(), Some("8.8.4.4"));
        let cleared = host
            .set_quality_settings(QualitySettingsChange {
                ping_target: Some(String::new()),
                speed_test_base_url: Some("ftp://bad".into()),
                ..Default::default()
            })
            .unwrap_err();
        assert!(cleared.message.contains("http:// or https://"), "{}", cleared.message);
        let cleared = host
            .set_quality_settings(QualitySettingsChange {
                ping_target: Some("".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(cleared.settings.ping_target, None);
        assert_eq!(host.ping_target.override_ip(), None);
        host.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn new_apps_are_seeded_silently_then_announced_once_and_toggleable() {
        let dir = temp_dir("new_apps");
        let host = EngineHost::with_admin(dir.clone(), true);
        host.traffic_monitor.record_bytes(
            5001,
            "browser",
            4096,
            false,
            None,
            None,
            None,
            TrafficScope::Internet,
            false,
        );
        host.detect_new_apps();
        assert!(host.new_app_alerts().events.is_empty());
        let saved = std::fs::read_to_string(dir.join("known-apps.json")).unwrap();
        assert!(saved.contains("name:browser"), "{saved}");

        host.traffic_monitor.record_bytes(
            5002,
            "newapp",
            4096,
            false,
            Some(r"C:\Apps\newapp.exe"),
            None,
            None,
            TrafficScope::Internet,
            false,
        );
        host.detect_new_apps();
        let status = host.new_app_alerts();
        assert_eq!(status.events.len(), 1);
        assert_eq!(status.events[0].process_name, "newapp");
        assert!(status.events[0].message.contains("newapp"));
        assert!(status.enabled);
        host.detect_new_apps();
        assert_eq!(host.new_app_alerts().events.len(), 1);

        let off = host.set_new_app_alerts_setting(false).unwrap();
        assert!(!off.enabled);
        let saved = std::fs::read_to_string(dir.join("notifications.json")).unwrap();
        assert!(saved.contains("\"newAppAlerts\": false"), "{saved}");
        host.traffic_monitor.record_bytes(
            5003,
            "quietapp",
            4096,
            false,
            None,
            None,
            None,
            TrafficScope::Internet,
            false,
        );
        host.detect_new_apps();
        assert_eq!(host.new_app_alerts().events.len(), 1);
        let known_text = std::fs::read_to_string(dir.join("known-apps.json")).unwrap();
        assert!(known_text.contains("name:quietapp"), "{known_text}");

        let (known, seeded) = load_known_apps(&dir.join("known-apps.json"));
        assert!(seeded);
        assert!(known.contains_key("name:quietapp"));
        assert!(!load_new_app_alerts(&dir.join("notifications.json")));
        host.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ip_names_save_load_remove_and_enrich_connection_and_host_history() {
        let dir = temp_dir("ip_names");
        let host = EngineHost::with_admin(dir.clone(), true);
        let stats = Arc::new(TrafficStatsDb::new(dir.join("traffic.db")).unwrap());
        let now = chrono::Utc::now();
        stats
            .record_connection_events(&[ConnectionEventRecord {
                timestamp: now,
                process_id: 42,
                process_name: "browser".into(),
                action: "Blocked".into(),
                protocol: "TCP".into(),
                local_endpoint: "192.168.1.2:50000".into(),
                remote_endpoint: "192.168.1.10:443".into(),
                remote_domain: Some("nas.local".into()),
                rule_name: None,
            }])
            .unwrap();
        stats
            .upsert_connection_flows(&[ConnectionFlowRecord {
                protocol: "TCP".into(),
                local_address: "192.168.1.2".into(),
                local_port: 50000,
                remote_address: "192.168.1.10".into(),
                remote_port: 443,
                established_at: now,
                last_seen_at: now,
                process_id: 42,
                process_name: "browser".into(),
                process_path: None,
                host: Some("192.168.1.10".into()),
                bytes_received: 1_000,
                bytes_sent: 200,
            }])
            .unwrap();
        *host.stats.lock() = Some(stats);

        assert!(host.ip_names_status().names.is_empty());
        let status = host.set_ip_name_setting(" 192.168.1.10 ", " Home server ").unwrap();
        assert_eq!(
            status.names,
            vec![IpNameEntry {
                ip: "192.168.1.10".into(),
                name: "Home server".into()
            }]
        );
        let saved = std::fs::read_to_string(dir.join("ip-names.json")).unwrap();
        assert!(saved.contains("\"ip\": \"192.168.1.10\""), "{saved}");
        assert!(saved.contains("\"name\": \"Home server\""), "{saved}");
        let status = host.set_ip_name_setting("2001:0DB8::0010", "NAS").unwrap();
        assert_eq!(status.names.len(), 2);
        assert_eq!(status.names[1].ip, "2001:db8::10");
        assert_eq!(host.ip_name_for_endpoint("[2001:db8::10]:443").as_deref(), Some("NAS"));
        assert!(host
            .set_ip_name_setting("router.local", "Router")
            .unwrap_err()
            .message
            .contains("IPv4 or IPv6"));
        assert!(host
            .set_ip_name_setting("192.168.1.11", &"x".repeat(MAX_IP_NAME_CHARS + 1))
            .is_err());

        let events = host
            .connection_history(ConnectionHistoryQuery::default().normalized())
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].remote_ip_name.as_deref(), Some("Home server"));
        let hosts = host
            .host_history(HostHistoryQuery { days: 30, limit: 50 })
            .unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].ip_name.as_deref(), Some("Home server"));

        let removed = host.set_ip_name_setting("192.168.1.10", "").unwrap();
        assert_eq!(removed.names.len(), 1);
        let events = host
            .connection_history(ConnectionHistoryQuery::default().normalized())
            .unwrap();
        assert_eq!(events[0].remote_ip_name, None);
        let hosts = host
            .host_history(HostHistoryQuery { days: 30, limit: 50 })
            .unwrap();
        assert_eq!(hosts[0].ip_name, None);
        let loaded = load_ip_names(&dir.join("ip-names.json"));
        assert_eq!(loaded.get("2001:db8::10").map(String::as_str), Some("NAS"));
        assert!(!loaded.contains_key("192.168.1.10"));

        host.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn advanced_url_logging_persists_toggles_capture_and_flushes_events() {
        let dir = temp_dir("url_logging");
        let host = EngineHost::with_admin(dir.clone(), true);
        assert!(!host.interceptor.url_capture().is_enabled());
        let stats = Arc::new(TrafficStatsDb::new(dir.join("traffic.db")).unwrap());
        *host.stats.lock() = Some(stats);

        let on = host
            .set_url_logging_setting(UrlLogSettingsChange {
                url_logging: Some(true),
            })
            .unwrap();
        assert!(on.url_logging);
        assert!(host.interceptor.url_capture().is_enabled());
        let saved = std::fs::read_to_string(dir.join("advanced.json")).unwrap();
        assert!(saved.contains("\"urlLogging\": true"), "{saved}");

        host.interceptor.url_capture().log_tls(
            true,
            42,
            "browser",
            "192.168.1.20:50000",
            "93.184.216.34:443",
            "example.com",
        );
        assert_eq!(host.pending_url_events.lock().len(), 1);
        let status = host.url_log(UrlLogQuery::default()).unwrap();
        assert!(status.enabled);
        assert_eq!(status.entries.len(), 1);
        assert_eq!(status.entries[0].url, "https://example.com/");
        assert_eq!(status.entries[0].process_name, "browser");
        assert!(host.pending_url_events.lock().is_empty());

        assert!(host.clear_url_log().unwrap());
        assert!(host.url_log(UrlLogQuery::default()).unwrap().entries.is_empty());
        let off = host
            .set_url_logging_setting(UrlLogSettingsChange {
                url_logging: Some(false),
            })
            .unwrap();
        assert!(!off.url_logging);
        assert!(!host.interceptor.url_capture().is_enabled());
        assert!(host
            .set_url_logging_setting(UrlLogSettingsChange::default())
            .is_err());

        let loaded = load_url_log_settings(&dir.join("advanced.json"));
        assert!(!loaded.url_logging);
        host.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn follow_line_is_carried_by_global_and_profile_limits_and_reported() {
        let dir = temp_dir("follow_line_host");
        let host = EngineHost::with_admin(dir.clone(), true);
        host.load_state();
        let limit = WholePcLimit {
            download_bytes_per_second: 1_000_000,
            upload_bytes_per_second: 0,
            include_lan: false,
            follow_line: true,
        };
        assert_eq!(host.set_pc_limit(limit).unwrap(), limit);
        assert_eq!(host.rate_limiter.pc_limit(), Some(limit));
        let saved = std::fs::read_to_string(dir.join("pc-limit.json")).unwrap();
        assert!(saved.contains("\"followLine\": true"), "{saved}");
        let status = host.diagnostics().following_line.expect("following the line");
        assert_eq!(status.ping_server, "8.8.8.8 or 9.9.9.9");
        assert_eq!(status.download_bytes_per_second, 1_000_000);
        assert_eq!(status.upload_bytes_per_second, 0);

        host.create_profile("Gaming").unwrap();
        let profile_limit = WholePcLimit {
            download_bytes_per_second: 512_000,
            upload_bytes_per_second: 64_000,
            include_lan: true,
            follow_line: true,
        };
        host.set_profile_pc_limit("Gaming", Some(profile_limit)).unwrap();
        host.switch_profile("Gaming").unwrap();
        assert_eq!(host.rate_limiter.pc_limit(), Some(profile_limit));
        let status = host.diagnostics().following_line.expect("profile follows the line");
        assert_eq!(status.download_bytes_per_second, 512_000);
        assert_eq!(status.upload_bytes_per_second, 64_000);

        host.switch_profile("Default").unwrap();
        assert_eq!(host.rate_limiter.pc_limit(), Some(limit));
        assert!(host.diagnostics().following_line.is_some());
        host.shutdown();

        let host2 = EngineHost::with_admin(dir.clone(), true);
        host2.load_state();
        assert_eq!(host2.pc_limit(), limit);
        assert_eq!(host2.rate_limiter.pc_limit(), Some(limit));
        assert!(host2.diagnostics().following_line.is_some());
        host2.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
impl EngineHost {
    /// Test helper kept for existing tests: applies the same prerequisite failure a non-admin
    /// `start()` records, without opening the driver, pipe or REST listeners.
    #[doc(hidden)]
    pub fn load_state_for_non_admin_test(&self) {
        self.mark_prerequisite_failure();
    }
}
