//! The service backend boundary: everything stateful the pipe server and REST router need is
//! reached through [`ServiceBackend`]. The engine host (next wave: `EngineWorker`/`Program`)
//! implements it on top of `RuleEngine`, `TrafficMonitor`, `ControlPlaneState`, storage and
//! the lookup services. [`InMemoryBackend`] is the simple test/demo implementation.

use crate::api::{ApiKeyError, ApiKeyList, ApiKeySettings};
use crate::security::{VirusTotalKeyError, VirusTotalKeySettings};
use crate::control::SaveProblems;
use crate::plugins::PluginManager;
use crate::storage::{ProcessTotalEntry, SetupBackup, TrafficStatEntry, TrafficStatsDb};
use crate::util::enrich_json_message;
use onl_core::ipc::{
    is_valid_command, requires_admin, DiagnosticInfo, CONNECTION_NOT_OPEN, RULE_NOT_FOUND,
};
use onl_core::normalize_process_name;
use onl_core::models::{
    AskAnswer, AskChoice, AskStatus, AutoPauseConfig, BandwidthAlertEvent, BandwidthAlertRule,
    BandwidthRule, ConnectionHistoryEvent, ConnectionHistoryQuery, GeoIpInfo, GeoIpStatus,
    HistoryRetention, HistoryRetentionChange, HistoryRetentionStatus, HostHistoryQuery,
    HostUsageEntry, IpNameEntry, IpNamesStatus, LatencyBucket, MeteredNetworks, NetworkState,
    NewAppAlertsStatus, OpenConnection, PcLimitSuggestion, PluginManifest, ProcessTrafficInfo,
    ProcessVerificationInfo, ProcessVerificationStatus, ProfileChoice, ProfileChooser,
    ProfilesSnapshot, ProfilesState, ProfileTriggers, QualitySettingsChange, QualityStatus,
    RestoreResult, TrafficSnapshot, UrlLogEntry, UrlLogQuery, UrlLogSettings,
    UrlLogSettingsChange, UrlLogStatus, WholePcLimit, WholePcLimitChange, MAX_IP_NAMES,
    normalize_ip_name_ip, normalize_ip_name_label,
};
use onl_engine::monitoring::ConnectionLogEntry;
use onl_engine::rules::QuotaState;
use parking_lot::RwLock;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendErrorKind {
    /// Bad payload, invalid rule, bad argument: HTTP 400.
    InvalidRequest,
    /// Missing rule/alert/prompt: HTTP 404.
    NotFound,
    /// A subsystem is not configured or the engine can't pause/resume/change now: HTTP 503.
    Unavailable,
    /// A lookup ran out of time: HTTP 504.
    TimedOut,
    /// Unexpected failure: HTTP 500.
    Internal,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendError {
    pub kind: BackendErrorKind,
    pub message: String,
}

impl BackendError {
    pub fn new(kind: BackendErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(BackendErrorKind::InvalidRequest, message)
    }
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(BackendErrorKind::NotFound, message)
    }
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(BackendErrorKind::Unavailable, message)
    }
    pub fn timed_out(message: impl Into<String>) -> Self {
        Self::new(BackendErrorKind::TimedOut, message)
    }
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(BackendErrorKind::Internal, message)
    }
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for BackendError {}

/// Maps a backend error to the REST status code used by the original router.
pub(crate) fn error_response(error: BackendError) -> crate::api::RestApiResponse {
    let status = match error.kind {
        BackendErrorKind::InvalidRequest => 400,
        BackendErrorKind::NotFound => 404,
        BackendErrorKind::Unavailable => 503,
        BackendErrorKind::TimedOut => 504,
        BackendErrorKind::Internal => 500,
    };
    crate::api::RestApiResponse::error(status, error.message)
}

/// Everything the IPC pipe server and REST API call. Every method is blocking and must return
/// promptly; lookup methods are expected to enforce their own timeouts.
///
/// `execute_command` has a default implementation that parses the pipe command payloads and
/// calls the typed methods below, so an implementor normally only overrides the operations it
/// supports. The default returns empty/default values or `Unavailable` errors.
pub trait ServiceBackend: Send + Sync {
    // ---- Diagnostics / monitoring ----
    fn diagnostics(&self) -> DiagnosticInfo {
        DiagnosticInfo::new()
    }
    fn snapshot(&self) -> TrafficSnapshot {
        TrafficSnapshot::default()
    }
    fn processes(&self) -> Vec<ProcessTrafficInfo> {
        Vec::new()
    }
    /// The network the service last read, for rule explanations.
    fn network_state(&self) -> Option<NetworkState> {
        self.diagnostics().network
    }

    /// Answers "which rule applies to this program, and why not the others".
    fn explain_rules(&self, program: &str) -> Vec<crate::control::RuleExplanation> {
        crate::control::program_rules::explain(self, program)
    }

    /// Checks that a rule list would import cleanly, without changing any rule.
    fn validate_rules_import(&self, json: &str) -> Result<(), BackendError> {
        let parsed: Vec<Option<BandwidthRule>> = serde_json::from_str(json).map_err(|e| {
            BackendError::invalid(format!("invalid JSON: {}", enrich_json_message(&e.to_string())))
        })?;
        if parsed.iter().any(Option::is_none) {
            return Err(BackendError::invalid("A rule in the list is empty."));
        }
        for rule in parsed.into_iter().flatten() {
            validate_rule(&rule)?;
        }
        Ok(())
    }

    /// What couldn't be saved, for `notSaved` in replies.
    fn save_problems(&self) -> Option<&SaveProblems> {
        None
    }

    // ---- Rules ----
    fn rules(&self) -> Vec<BandwidthRule> {
        Vec::new()
    }
    fn rule(&self, id: Uuid) -> Option<BandwidthRule> {
        self.rules().into_iter().find(|rule| rule.id == id)
    }
    fn add_rule(&self, _rule: BandwidthRule) -> Result<BandwidthRule, BackendError> {
        Err(BackendError::unavailable("rule engine unavailable"))
    }
    /// Returns `Ok(false)` when no rule with that id exists (it stays deleted).
    fn update_rule(&self, _rule: BandwidthRule) -> Result<bool, BackendError> {
        Err(BackendError::unavailable("rule engine unavailable"))
    }
    fn remove_rule(&self, _id: Uuid) {}
    fn import_rules(&self, _json: &str, _replace: bool) -> Result<(), BackendError> {
        Err(BackendError::unavailable("rule engine unavailable"))
    }
    fn export_rules(&self) -> Result<String, BackendError> {
        Ok("[]".to_string())
    }
    fn group_names(&self) -> Vec<String> {
        Vec::new()
    }
    fn rules_by_group(&self, _group_name: &str) -> Vec<BandwidthRule> {
        Vec::new()
    }

    // ---- Traffic history ----
    fn stats_hourly(
        &self,
        _process_name: Option<&str>,
        _hours: i32,
    ) -> Result<Vec<TrafficStatEntry>, BackendError> {
        Err(BackendError::unavailable("stats unavailable"))
    }
    fn stats_daily(
        &self,
        _process_name: Option<&str>,
        _days: i32,
    ) -> Result<Vec<TrafficStatEntry>, BackendError> {
        Err(BackendError::unavailable("stats unavailable"))
    }
    fn stats_top(&self, _days: i32, _limit: i32) -> Result<Vec<ProcessTotalEntry>, BackendError> {
        Err(BackendError::unavailable("stats unavailable"))
    }

    // ---- Quotas / connections / ask ----
    fn quotas(&self) -> Vec<QuotaState> {
        Vec::new()
    }
    fn connection_log(&self) -> Vec<ConnectionLogEntry> {
        Vec::new()
    }
    /// Persisted connection decisions, newest first, filtered by the query.
    fn connection_history(
        &self,
        _query: ConnectionHistoryQuery,
    ) -> Result<Vec<ConnectionHistoryEvent>, BackendError> {
        Ok(Vec::new())
    }
    /// Hosts by bytes moved during the query's days.
    fn host_history(&self, _query: HostHistoryQuery) -> Result<Vec<HostUsageEntry>, BackendError> {
        Ok(Vec::new())
    }
    fn open_connections(&self, _process_id: Option<u32>) -> Vec<OpenConnection> {
        Vec::new()
    }
    /// Closes one open TCP connection; Ok(false) when it isn't open any more.
    fn close_connection(&self, _connection: &OpenConnection) -> Result<bool, BackendError> {
        Err(BackendError::unavailable("engine control unavailable"))
    }
    fn ask_status(&self) -> AskStatus {
        AskStatus::default()
    }
    fn set_ask_mode(&self, _enabled: bool) -> Result<AskStatus, BackendError> {
        Err(BackendError::unavailable("engine control unavailable"))
    }
    /// Turns "Also ask on metered connections" on or off (OpenNetLimit 1.3.1).
    fn set_ask_when_metered(&self, _on: bool) -> Result<AskStatus, BackendError> {
        Err(BackendError::unavailable("engine control unavailable"))
    }
    fn answer_ask(&self, _answer: AskAnswer) -> Result<AskStatus, BackendError> {
        Err(BackendError::unavailable("engine control unavailable"))
    }

    // ---- Bandwidth alerts ----
    fn alert_rules(&self) -> Vec<BandwidthAlertRule> {
        Vec::new()
    }
    fn alert_rule(&self, id: Uuid) -> Option<BandwidthAlertRule> {
        self.alert_rules().into_iter().find(|rule| rule.id == id)
    }
    fn add_alert_rule(&self, _rule: BandwidthAlertRule) -> Result<(), BackendError> {
        Err(BackendError::unavailable("alert tracker unavailable"))
    }
    fn update_alert_rule(&self, _rule: BandwidthAlertRule) -> Result<(), BackendError> {
        Err(BackendError::unavailable("alert tracker unavailable"))
    }
    fn remove_alert_rule(&self, _id: Uuid) {}
    fn alert_events(&self, _limit: usize) -> Vec<BandwidthAlertEvent> {
        Vec::new()
    }

    // ---- Plugins / lookup services ----
    fn plugins(&self) -> Vec<PluginManifest> {
        Vec::new()
    }
    fn reload_plugins(&self) -> Vec<PluginManifest> {
        Vec::new()
    }
    fn verify_process(&self, _process_path: &str) -> Result<ProcessVerificationInfo, BackendError> {
        Err(BackendError::unavailable("verification unavailable"))
    }
    fn verification_cache(&self) -> Vec<ProcessVerificationInfo> {
        Vec::new()
    }
    fn geoip(&self, _ip: IpAddr) -> Result<GeoIpInfo, BackendError> {
        Err(BackendError::unavailable("geoip unavailable"))
    }
    fn geoip_cache(&self) -> Vec<GeoIpInfo> {
        Vec::new()
    }

    // ---- Whole-PC limit / engine control ----
    fn pc_limit(&self) -> WholePcLimit {
        WholePcLimit::OFF
    }
    fn set_pc_limit(&self, _limit: WholePcLimit) -> Result<WholePcLimit, BackendError> {
        Err(BackendError::unavailable("engine control unavailable"))
    }
    fn change_pc_limit(&self, _change: WholePcLimitChange) -> Result<WholePcLimit, BackendError> {
        Err(BackendError::unavailable("engine control unavailable"))
    }
    /// Pauses the engine (the flag keeps it paused across restarts) and returns the new status.
    fn pause(&self, _stay_paused: bool) -> Result<DiagnosticInfo, BackendError> {
        Err(BackendError::unavailable("engine control unavailable"))
    }
    fn resume(&self) -> Result<DiagnosticInfo, BackendError> {
        Err(BackendError::unavailable("engine control unavailable"))
    }

    // ---- History retention / backup / restore ----
    fn history_retention(&self) -> HistoryRetentionStatus {
        HistoryRetentionStatus::default()
    }
    fn change_history_retention(
        &self,
        _change: HistoryRetentionChange,
    ) -> Result<HistoryRetentionStatus, BackendError> {
        Err(BackendError::unavailable("history settings unavailable"))
    }
    fn backup(&self) -> Result<serde_json::Value, BackendError> {
        Err(BackendError::unavailable("engine control unavailable"))
    }
    fn restore(&self, _json: &str, _preview: bool) -> Result<RestoreResult, BackendError> {
        Err(BackendError::unavailable("engine control unavailable"))
    }

    // ---- Auto-pause / metered networks / rule profiles ----
    fn auto_pause_config(&self) -> AutoPauseConfig {
        AutoPauseConfig::default()
    }
    fn set_auto_pause_config(
        &self,
        _config: AutoPauseConfig,
    ) -> Result<AutoPauseConfig, BackendError> {
        Err(BackendError::unavailable("engine control unavailable"))
    }
    fn metered_networks(&self) -> MeteredNetworks {
        MeteredNetworks::default()
    }
    fn set_metered_networks(
        &self,
        _networks: MeteredNetworks,
    ) -> Result<MeteredNetworks, BackendError> {
        Err(BackendError::unavailable("engine control unavailable"))
    }
    fn profiles(&self) -> ProfilesSnapshot {
        ProfilesSnapshot::default()
    }
    fn create_profile(&self, _name: &str) -> Result<ProfilesSnapshot, BackendError> {
        Err(BackendError::unavailable("engine control unavailable"))
    }
    fn switch_profile(&self, _name: &str) -> Result<ProfilesSnapshot, BackendError> {
        Err(BackendError::unavailable("engine control unavailable"))
    }
    fn use_automatic_profile(&self) -> Result<ProfilesSnapshot, BackendError> {
        Err(BackendError::unavailable("engine control unavailable"))
    }
    fn delete_profile(&self, _name: &str) -> Result<ProfilesSnapshot, BackendError> {
        Err(BackendError::unavailable("engine control unavailable"))
    }
    fn set_profile_triggers(
        &self,
        _name: &str,
        _json: &str,
    ) -> Result<ProfilesSnapshot, BackendError> {
        Err(BackendError::unavailable("engine control unavailable"))
    }
    fn set_profile_pc_limit(
        &self,
        _name: &str,
        _limit: Option<WholePcLimit>,
    ) -> Result<ProfilesSnapshot, BackendError> {
        Err(BackendError::unavailable("engine control unavailable"))
    }
    fn active_profile(&self) -> String {
        ProfilesState::DEFAULT_PROFILE_NAME.to_string()
    }

    // ---- Stats / whole-PC limit suggestion ----
    fn pc_limit_suggestion(&self) -> Result<PcLimitSuggestion, BackendError> {
        Err(BackendError::unavailable("stats unavailable"))
    }

    // ---- VirusTotal key settings ----
    /// Whether [`set_virus_total_key`](Self::set_virus_total_key) /
    /// [`clear_virus_total_key`](Self::clear_virus_total_key) are backed by settings.
    fn has_virus_total_key_settings(&self) -> bool {
        false
    }
    fn set_virus_total_key(&self, _key: Option<&str>) -> Result<String, BackendError> {
        Err(BackendError::unavailable("VirusTotal key settings unavailable"))
    }
    fn clear_virus_total_key(&self) -> Result<String, BackendError> {
        Err(BackendError::unavailable("VirusTotal key settings unavailable"))
    }

    // ---- API key settings ----
    /// Whether [`set_api_key`](Self::set_api_key) / [`clear_api_key`](Self::clear_api_key) are
    /// backed by settings. Checked before payload parsing, as the original does.
    fn has_api_key_settings(&self) -> bool {
        false
    }
    fn set_api_key(&self, _key: Option<&str>) -> Result<String, BackendError> {
        Err(BackendError::unavailable("API key settings unavailable"))
    }
    fn clear_api_key(&self) -> Result<String, BackendError> {
        Err(BackendError::unavailable("API key settings unavailable"))
    }
    fn api_key_list(&self) -> Result<ApiKeyList, BackendError> {
        Err(BackendError::unavailable("API key settings unavailable"))
    }
    fn create_api_key(&self, _name: Option<&str>, _key: Option<&str>) -> Result<String, BackendError> {
        Err(BackendError::unavailable("API key settings unavailable"))
    }
    fn revoke_api_key(&self, _id_or_name: &str) -> Result<String, BackendError> {
        Err(BackendError::unavailable("API key settings unavailable"))
    }
    /// Local TCP/UDP sockets and their owning processes, optionally only on one port.
    fn port_owners(&self, _port: Option<u16>) -> Result<Vec<onl_core::models::PortOwner>, BackendError> {
        Err(BackendError::unavailable("engine control unavailable"))
    }

    // ---- Connection quality and speed test ----
    fn quality(&self) -> QualityStatus {
        QualityStatus::default()
    }
    fn set_quality(&self, _change: QualitySettingsChange) -> Result<QualityStatus, BackendError> {
        Err(BackendError::unavailable("quality settings unavailable"))
    }
    fn latency_history(&self, _hours: i32) -> Result<Vec<LatencyBucket>, BackendError> {
        Ok(Vec::new())
    }
    fn run_speed_test(&self) -> Result<bool, BackendError> {
        Err(BackendError::unavailable("speed test unavailable"))
    }

    // ---- New-app alerts ----
    fn new_app_alerts(&self) -> NewAppAlertsStatus {
        NewAppAlertsStatus::default()
    }
    fn set_new_app_alerts(&self, _enabled: bool) -> Result<NewAppAlertsStatus, BackendError> {
        Err(BackendError::unavailable("notification settings unavailable"))
    }

    // ---- Friendly IP names ----
    fn ip_names(&self) -> IpNamesStatus {
        IpNamesStatus::default()
    }
    /// Sets (or, with an empty name, removes) the friendly name for one IP address.
    fn set_ip_name(&self, _ip: &str, _name: &str) -> Result<IpNamesStatus, BackendError> {
        Err(BackendError::unavailable("IP names unavailable"))
    }

    // ---- Advanced URL logging ----
    fn url_log(&self, _query: UrlLogQuery) -> Result<UrlLogStatus, BackendError> {
        Ok(UrlLogStatus::default())
    }
    fn set_url_logging(
        &self,
        _change: UrlLogSettingsChange,
    ) -> Result<UrlLogSettings, BackendError> {
        Err(BackendError::unavailable("URL logging unavailable"))
    }
    fn clear_url_log(&self) -> Result<bool, BackendError> {
        Err(BackendError::unavailable("URL logging unavailable"))
    }

    /// Why changes to rules, alerts and the whole-PC limit are refused, or `None`.
    fn changes_refused(&self) -> Option<String> {
        None
    }

    /// Runs one named-pipe command (`command` case-insensitive, `payload` verbatim after the
    /// first space) and returns the compact JSON reply, or an error that the pipe server wraps
    /// as `{"error": "..."}`. Mirrors `PipeServer.ProcessCommandAsync`.
    fn execute_command(
        &self,
        command: &str,
        payload: &str,
        is_admin: bool,
    ) -> Result<String, BackendError> {
        let action = command.to_ascii_uppercase();
        if !is_valid_command(&action) {
            return Err(BackendError::invalid("unknown command"));
        }
        if requires_admin(&action) && !is_admin {
            return Err(BackendError::invalid("unauthorized: admin required"));
        }
        match action.as_str() {
            "SNAPSHOT" => to_json(&self.snapshot()),
            "RULES" => to_json(&self.rules()),
            "PROCESSES" => to_json(&self.processes()),
            "STATUS" => to_json(&self.diagnostics()),
            "CONNECTION_LOG" => to_json(&self.connection_log()),
            "CONNECTION_HISTORY" => {
                let query = parse_connection_history_query(payload).map_err(BackendError::invalid)?;
                to_json(&self.connection_history(query)?)
            }
            "HOSTS" => {
                let query = parse_host_history_query(payload).map_err(BackendError::invalid)?;
                to_json(&self.host_history(query)?)
            }
            "QUALITY" => to_json(&self.quality()),
            "SET_QUALITY" => {
                let change: QualitySettingsChange = serde_json::from_str(payload.trim())
                    .map_err(|e| BackendError::invalid(format!("invalid quality settings: {e}")))?;
                if change.is_empty() {
                    return Err(BackendError::invalid(
                        "give at least one of latencyMonitoring, pingTarget, speedTestSchedule or speedTestBaseUrl",
                    ));
                }
                to_json(&self.set_quality(change)?)
            }
            "LATENCY_HISTORY" => {
                let hours = parse_latency_hours(payload).map_err(BackendError::invalid)?;
                to_json(&self.latency_history(hours)?)
            }
            "RUN_SPEED_TEST" => {
                let started = self.run_speed_test()?;
                to_json(&serde_json::json!({ "started": started }))
            }
            "NEW_APP_ALERTS" => to_json(&self.new_app_alerts()),
            "SET_NEW_APP_ALERTS" => {
                let enabled = parse_new_app_alerts_request(payload).map_err(BackendError::invalid)?;
                to_json(&self.set_new_app_alerts(enabled)?)
            }
            "IP_NAMES" => to_json(&self.ip_names()),
            "SET_IP_NAME" => {
                let (ip, name) = parse_ip_name_request(payload).map_err(BackendError::invalid)?;
                to_json(&self.set_ip_name(&ip, &name)?)
            }
            "URL_LOG" => {
                let query = parse_url_log_query(payload).map_err(BackendError::invalid)?;
                to_json(&self.url_log(query)?)
            }
            "SET_URL_LOGGING" => {
                let change = parse_url_log_settings_change(payload).map_err(BackendError::invalid)?;
                to_json(&self.set_url_logging(change)?)
            }
            "CLEAR_URL_LOG" => {
                let cleared = self.clear_url_log()?;
                to_json(&serde_json::json!({ "cleared": cleared }))
            }
            "EXPORT_RULES" => {
                let exported = self.export_rules()?;
                let value: serde_json::Value = serde_json::from_str(&exported)
                    .map_err(|e| BackendError::internal(format!("invalid JSON: {e}")))?;
                serde_json::to_string(&value).map_err(|e| BackendError::internal(e.to_string()))
            }
            "STATS_HOURLY" => {
                let process_name = pipe_process_arg(payload);
                to_json(&self.stats_hourly(process_name.as_deref(), 24)?)
            }
            "STATS_DAILY" => {
                let (process_name, days) = daily_stats_payload(payload);
                to_json(&self.stats_daily(process_name.as_deref(), days)?)
            }
            "STATS_TOP" => {
                let days = if payload.trim().is_empty() {
                    7
                } else {
                    payload
                        .trim()
                        .parse::<i32>()
                        .ok()
                        .filter(|days| *days > 0)
                        .map(|days| days.min(365))
                        .ok_or_else(|| BackendError::invalid("invalid days"))?
                };
                to_json(&self.stats_top(days, 20)?)
            }
            "QUOTAS" => to_json(&self.quotas()),
            "ALERT_RULES" => to_json(&self.alert_rules()),
            "ALERT_EVENTS" => to_json(&self.alert_events(100)),
            "PLUGINS" => to_json(&self.plugins()),
            "GROUPS" => to_json(&self.group_names()),
            "GROUP_RULES" => {
                if payload.trim().is_empty() {
                    return Err(BackendError::invalid("group name is required"));
                }
                to_json(&self.rules_by_group(payload.trim()))
            }
            "EXPLAIN_RULES" => {
                let program = payload.trim();
                if program.is_empty() {
                    return Err(BackendError::invalid("name a program"));
                }
                if crate::control::program_rules::is_too_long(program) {
                    return Err(BackendError::invalid(
                        crate::control::program_rules::NAME_TOO_LONG,
                    ));
                }
                to_json(&self.explain_rules(program))
            }
            "HISTORY" => to_json(&self.history_retention()),
            "SET_HISTORY" => {
                let change = HistoryRetentionChange::parse(payload).map_err(BackendError::invalid)?;
                to_json(&self.change_history_retention(change)?)
            }
            "BACKUP" => {
                let backup = self.backup()?;
                serde_json::to_string(&backup).map_err(|e| BackendError::internal(e.to_string()))
            }
            "RESTORE" => to_json(&self.restore(payload, false)?),
            "PREVIEW_RESTORE" => to_json(&self.restore(payload, true)?),
            "CLOSE_CONNECTION" => {
                let connection = match serde_json::from_str::<Option<OpenConnection>>(payload) {
                    Ok(Some(connection)) => connection,
                    Ok(None) => {
                        return Err(BackendError::invalid(
                            "only a TCP connection can be closed: send one as connections/open lists it",
                        ))
                    }
                    Err(e) => {
                        return Err(BackendError::invalid(format!(
                            "invalid JSON: {}",
                            enrich_json_message(&e.to_string())
                        )))
                    }
                };
                if !connection.protocol.eq_ignore_ascii_case("Tcp") {
                    return Err(BackendError::invalid(
                        "only a TCP connection can be closed: send one as connections/open lists it",
                    ));
                }
                if self.close_connection(&connection)? {
                    to_json(&serde_json::json!({ "ok": true }))
                } else {
                    Err(BackendError::not_found(CONNECTION_NOT_OPEN))
                }
            }
            "AUTO_PAUSE" => to_json(&self.auto_pause_config()),
            "SET_AUTO_PAUSE" => {
                let current = self.auto_pause_config();
                let config = AutoPauseConfig::apply_json(payload, &current)
                    .map_err(BackendError::invalid)?;
                to_json(&self.set_auto_pause_config(config)?)
            }
            "METERED_NETWORKS" => to_json(&self.metered_networks()),
            "SET_METERED_NETWORKS" => {
                let networks = MeteredNetworks::parse(payload).map_err(BackendError::invalid)?;
                to_json(&self.set_metered_networks(networks)?)
            }
            "PROFILES" => to_json(&self.profiles()),
            "ADD_PROFILE" => {
                let name = profile_mutation_name(payload)?;
                to_json(&self.create_profile(&name)?)
            }
            "USE_PROFILE" => {
                if payload.trim_start().starts_with('{') {
                    let request = parse_profile_name_request(payload)?;
                    if request.automatic == Some(true) && request.name.is_none() {
                        return to_json(&self.use_automatic_profile()?);
                    }
                }
                let name = profile_mutation_name(payload)?;
                to_json(&self.switch_profile(&name)?)
            }
            "DELETE_PROFILE" => {
                let name = profile_mutation_name(payload)?;
                to_json(&self.delete_profile(&name)?)
            }
            "SET_PROFILE_TRIGGERS" => {
                let name = profile_mutation_name(payload)?;
                to_json(&self.set_profile_triggers(&name, payload)?)
            }
            "SET_PROFILE_PC_LIMIT" => {
                let name = profile_mutation_name(payload)?;
                let limit = parse_profile_pc_limit_payload(payload)?;
                to_json(&self.set_profile_pc_limit(&name, limit)?)
            }
            "PC_LIMIT_SUGGESTION" => to_json(&self.pc_limit_suggestion()?),
            "SET_VIRUSTOTAL_KEY" => {
                if !self.has_virus_total_key_settings() {
                    return Err(BackendError::unavailable(
                        "VirusTotal key settings unavailable",
                    ));
                }
                let key = parse_api_key_request(payload).map_err(BackendError::invalid)?;
                let message = self.set_virus_total_key(key.as_deref())?;
                to_json(&serde_json::json!({ "ok": true, "message": message }))
            }
            "CLEAR_VIRUSTOTAL_KEY" => {
                if !self.has_virus_total_key_settings() {
                    return Err(BackendError::unavailable(
                        "VirusTotal key settings unavailable",
                    ));
                }
                let message = self.clear_virus_total_key()?;
                to_json(&serde_json::json!({ "ok": true, "message": message }))
            }
            "ADD_RULE" => {
                let rule = parse_rule_payload(payload, "invalid rule")?;
                let added = self.add_rule(rule)?;
                to_json(&serde_json::json!({ "ok": true, "id": added.id }))
            }
            "REMOVE_RULE" => {
                let id = parse_guid_payload(payload)?;
                self.remove_rule(id);
                to_json(&serde_json::json!({ "ok": true }))
            }
            "UPDATE_RULE" => {
                let rule = parse_rule_payload(payload, "invalid rule")?;
                let id = rule.id;
                if self.update_rule(rule)? {
                    to_json(&serde_json::json!({ "ok": true, "id": id }))
                } else {
                    Err(BackendError::not_found(RULE_NOT_FOUND))
                }
            }
            "IMPORT_RULES" => {
                self.import_rules(payload, false)?;
                to_json(&serde_json::json!({ "ok": true }))
            }
            "ADD_ALERT_RULE" => {
                let rule = parse_alert_rule_payload(payload, "invalid alert rule")?;
                let id = rule.id;
                self.add_alert_rule(rule)?;
                to_json(&serde_json::json!({ "ok": true, "id": id }))
            }
            "UPDATE_ALERT_RULE" => {
                let rule = parse_alert_rule_payload(payload, "invalid alert rule")?;
                let id = rule.id;
                self.update_alert_rule(rule)?;
                to_json(&serde_json::json!({ "ok": true, "id": id }))
            }
            "REMOVE_ALERT_RULE" => {
                let id = parse_guid_payload(payload)?;
                self.remove_alert_rule(id);
                to_json(&serde_json::json!({ "ok": true }))
            }
            "RELOAD_PLUGINS" => to_json(&self.reload_plugins()),
            "VERIFY_PROCESS" => {
                if payload.trim().is_empty() {
                    return Err(BackendError::invalid("process path is required"));
                }
                to_json(&self.verify_process(payload.trim())?)
            }
            "GEOIP" => {
                let Ok(ip) = payload.trim().parse::<IpAddr>() else {
                    return Err(BackendError::invalid("valid IP address is required"));
                };
                to_json(&self.geoip(ip)?)
            }
            "PAUSE" => {
                let stay_paused = parse_pause_request(payload).map_err(BackendError::invalid)?;
                to_json(&self.pause(stay_paused)?)
            }
            "RESUME" => to_json(&self.resume()?),
            "SET_API_KEY" => {
                if !self.has_api_key_settings() {
                    return Err(BackendError::unavailable("API key settings unavailable"));
                }
                let key = parse_api_key_request(payload).map_err(BackendError::invalid)?;
                let message = self.set_api_key(key.as_deref())?;
                to_json(&serde_json::json!({ "ok": true, "message": message }))
            }
            "CLEAR_API_KEY" => {
                if !self.has_api_key_settings() {
                    return Err(BackendError::unavailable("API key settings unavailable"));
                }
                let message = self.clear_api_key()?;
                to_json(&serde_json::json!({ "ok": true, "message": message }))
            }
            "API_KEYS" => {
                if !self.has_api_key_settings() {
                    return Err(BackendError::unavailable("API key settings unavailable"));
                }
                to_json(&self.api_key_list()?)
            }
            "CREATE_API_KEY" => {
                if !self.has_api_key_settings() {
                    return Err(BackendError::unavailable("API key settings unavailable"));
                }
                let request = parse_create_api_key_request(payload).map_err(BackendError::invalid)?;
                let message = self.create_api_key(request.name.as_deref(), request.key.as_deref())?;
                to_json(&serde_json::json!({ "ok": true, "message": message }))
            }
            "REVOKE_API_KEY" => {
                if !self.has_api_key_settings() {
                    return Err(BackendError::unavailable("API key settings unavailable"));
                }
                let target = parse_revoke_api_key_request(payload).map_err(BackendError::invalid)?;
                let message = self.revoke_api_key(&target)?;
                to_json(&serde_json::json!({ "ok": true, "message": message }))
            }
            "PORTS" => {
                let port = parse_optional_port(payload).map_err(BackendError::invalid)?;
                to_json(&self.port_owners(port)?)
            }
            "PC_LIMIT" => to_json(&self.pc_limit()),
            "SET_PC_LIMIT" => {
                let limit = WholePcLimit::parse(payload).map_err(BackendError::invalid)?;
                to_json(&self.set_pc_limit(limit)?)
            }
            "CHANGE_PC_LIMIT" => {
                let change = WholePcLimitChange::parse(payload).map_err(BackendError::invalid)?;
                to_json(&self.change_pc_limit(change)?)
            }
            "CONNECTIONS" => {
                let process_id = if payload.trim().is_empty() {
                    None
                } else {
                    match payload.trim().parse::<u32>() {
                        Ok(id) => Some(id),
                        Err(_) => {
                            return Err(BackendError::invalid(
                                "give a process ID, or nothing for every process",
                            ))
                        }
                    }
                };
                to_json(&self.open_connections(process_id))
            }
            "ASK" => to_json(&self.ask_status()),
            "SET_ASK_MODE" => {
                let request = parse_ask_mode_request(payload).map_err(BackendError::invalid)?;
                if request.enabled.is_none() && request.ask_when_metered.is_none() {
                    return Err(BackendError::invalid(
                        "say whether Ask mode is on: {\"enabled\": true} or {\"enabled\": false}",
                    ));
                }
                if let Some(enabled) = request.enabled {
                    self.set_ask_mode(enabled)?;
                }
                if let Some(on) = request.ask_when_metered {
                    to_json(&self.set_ask_when_metered(on)?)
                } else {
                    to_json(&self.ask_status())
                }
            }
            "ASK_ANSWER" => {
                let answer = match parse_ask_answer(payload).map_err(BackendError::invalid)? {
                    Some(answer) if !answer.id.is_nil() => answer,
                    _ => return Err(BackendError::invalid("say which prompt this answers (id)")),
                };
                to_json(&self.answer_ask(answer)?)
            }
            _ => Err(BackendError::invalid("unknown command")),
        }
    }
}

fn to_json<T: Serialize>(value: &T) -> Result<String, BackendError> {
    serde_json::to_string(value).map_err(|e| BackendError::internal(e.to_string()))
}

fn pipe_process_arg(payload: &str) -> Option<String> {
    if payload.trim().is_empty() {
        None
    } else {
        normalize_process_name(Some(payload))
    }
}

/// The payload of the `STATS_DAILY` pipe command: JSON `{"process": ..., "days": N}` as sent by
/// OpenNetLimit 1.3.1 UIs, or a bare process name / nothing from older ones (30 days).
fn daily_stats_payload(payload: &str) -> (Option<String>, i32) {
    let trimmed = payload.trim();
    if trimmed.starts_with('{') && trimmed.contains('"') {
        if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed) {
            let process = map
                .get("process")
                .and_then(serde_json::Value::as_str)
                .filter(|name| !name.trim().is_empty())
                .and_then(|name| normalize_process_name(Some(name)));
            let days = map
                .get("days")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(30)
                .clamp(1, 3650) as i32;
            return (process, days);
        }
    }
    (pipe_process_arg(payload), 30)
}

/// The fields of a profile name request (`{"name": "...", "automatic": ...}`), case-insensitive.
#[derive(Debug, Default)]
pub(crate) struct ProfileNameRequest {
    pub(crate) name: Option<String>,
    pub(crate) automatic: Option<bool>,
}

pub(crate) fn parse_profile_name_request(payload: &str) -> Result<ProfileNameRequest, BackendError> {
    let value: serde_json::Value = serde_json::from_str(payload).map_err(|e| {
        BackendError::invalid(format!(
            "invalid JSON: {}",
            enrich_json_message(&e.to_string())
        ))
    })?;
    let map = match value {
        serde_json::Value::Null => return Ok(ProfileNameRequest::default()),
        serde_json::Value::Object(map) => map,
        _ => {
            return Err(BackendError::invalid(
                "invalid JSON: expected a JSON object",
            ))
        }
    };
    let mut request = ProfileNameRequest::default();
    for (key, value) in map {
        if key.eq_ignore_ascii_case("name") {
            match value {
                serde_json::Value::Null => {}
                serde_json::Value::String(name) => request.name = Some(name),
                _ => return Err(BackendError::invalid("invalid JSON: name must be a string")),
            }
        } else if key.eq_ignore_ascii_case("automatic") {
            match value {
                serde_json::Value::Null => {}
                serde_json::Value::Bool(flag) => request.automatic = Some(flag),
                _ => {
                    return Err(BackendError::invalid(
                        "invalid JSON: automatic must be true or false",
                    ))
                }
            }
        }
    }
    Ok(request)
}

fn profile_mutation_name(payload: &str) -> Result<String, BackendError> {
    let trimmed = payload.trim();
    let name = if trimmed.starts_with('{') {
        parse_profile_name_request(trimmed)?.name
    } else {
        Some(trimmed.to_string())
    };
    match name {
        Some(name) if !name.trim().is_empty() => Ok(name),
        _ => Err(BackendError::invalid("profile name is required")),
    }
}

/// The limit in `{"name":"Gaming","limit":{...}}`, or None when it's sent as null to take the
/// profile's own away.
fn parse_profile_pc_limit_payload(payload: &str) -> Result<Option<WholePcLimit>, BackendError> {
    const MISSING: &str = "send the profile's limit, or null for none of its own: {\"name\":\"Gaming\",\"limit\":{\"downloadBytesPerSecond\":1048576}}";
    let trimmed = payload.trim_start();
    if !trimmed.starts_with('{') {
        return Err(BackendError::invalid(MISSING));
    }
    let value: serde_json::Value = serde_json::from_str(payload).map_err(|e| {
        BackendError::invalid(format!(
            "invalid JSON: {}",
            enrich_json_message(&e.to_string())
        ))
    })?;
    let Some(map) = value.as_object() else {
        return Err(BackendError::invalid(MISSING));
    };
    let Some(limit) = map
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("limit"))
        .map(|(_, value)| value)
    else {
        return Err(BackendError::invalid(MISSING));
    };
    if limit.is_null() {
        return Ok(None);
    }
    WholePcLimit::parse(&limit.to_string())
        .map(Some)
        .map_err(BackendError::invalid)
}

pub(crate) fn build_profiles_snapshot(
    state: &ProfilesState,
    active: &str,
    choice: ProfileChoice,
    rules: &[BandwidthRule],
) -> ProfilesSnapshot {
    let mut counts: Vec<(String, i32)> = Vec::new();
    for rule in rules {
        let Some(profile) = rule
            .profile_name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
        else {
            continue;
        };
        if let Some((_, count)) = counts
            .iter_mut()
            .find(|(name, _)| name.eq_ignore_ascii_case(profile))
        {
            *count += 1;
        } else {
            counts.push((profile.to_string(), 1));
        }
    }
    let summaries = state
        .profiles
        .iter()
        .map(|name| {
            let rule_count = counts
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, count)| *count)
                .unwrap_or(0);
            let triggers = state.triggers_of(name);
            ProfileSummaryFields {
                name: name.clone(),
                is_active: name.eq_ignore_ascii_case(active),
                is_default: ProfilesState::is_default_name(name),
                rule_count,
                programs: triggers.programs,
                networks: triggers.networks,
                pc_limit: state.pc_limit_of(name),
            }
            .into()
        })
        .collect();
    ProfilesSnapshot {
        active_profile: active.to_string(),
        profiles: summaries,
        automatic: state.is_automatic(),
        choice: Some(choice),
    }
}

struct ProfileSummaryFields {
    name: String,
    is_active: bool,
    is_default: bool,
    rule_count: i32,
    programs: Vec<String>,
    networks: Vec<String>,
    pc_limit: Option<WholePcLimit>,
}

impl From<ProfileSummaryFields> for onl_core::models::ProfileSummary {
    fn from(fields: ProfileSummaryFields) -> Self {
        Self {
            name: fields.name,
            is_active: fields.is_active,
            is_default: fields.is_default,
            rule_count: fields.rule_count,
            programs: fields.programs,
            networks: fields.networks,
            pc_limit: fields.pc_limit,
        }
    }
}

fn parse_guid_payload(payload: &str) -> Result<Uuid, BackendError> {
    Uuid::parse_str(payload.trim()).map_err(|_| BackendError::invalid("invalid guid"))
}

fn parse_rule_payload(payload: &str, empty_message: &str) -> Result<BandwidthRule, BackendError> {
    match serde_json::from_str::<Option<BandwidthRule>>(payload) {
        Ok(Some(rule)) => Ok(rule),
        Ok(None) => Err(BackendError::invalid(empty_message)),
        Err(e) => Err(BackendError::invalid(format!(
            "invalid JSON: {}",
            enrich_json_message(&e.to_string())
        ))),
    }
}

fn parse_alert_rule_payload(
    payload: &str,
    empty_message: &str,
) -> Result<BandwidthAlertRule, BackendError> {
    match serde_json::from_str::<Option<BandwidthAlertRule>>(payload) {
        Ok(Some(rule)) => Ok(rule),
        Ok(None) => Err(BackendError::invalid(empty_message)),
        Err(e) => Err(BackendError::invalid(format!(
            "invalid JSON: {}",
            enrich_json_message(&e.to_string())
        ))),
    }
}

fn serde_json_error(e: &serde_json::Error) -> String {
    format!("invalid JSON: {}", enrich_json_message(&e.to_string()))
}

/// Parses `{"stayPaused": bool}` for PAUSE. Empty payload or JSON `null` means `false`.
pub(crate) fn parse_pause_request(payload: &str) -> Result<bool, String> {
    if payload.trim().is_empty() {
        return Ok(false);
    }
    let value: serde_json::Value = serde_json::from_str(payload).map_err(|e| serde_json_error(&e))?;
    match value {
        serde_json::Value::Null => Ok(false),
        serde_json::Value::Object(map) => match map.get("stayPaused") {
            None => Ok(false),
            Some(serde_json::Value::Bool(value)) => Ok(*value),
            Some(_) => Err("invalid JSON: stayPaused must be true or false".to_string()),
        },
        _ => Err("invalid JSON: expected a JSON object".to_string()),
    }
}

/// Parses `{"key": "..."}` for SET_API_KEY. Invalid JSON never echoes the payload.
pub(crate) fn parse_api_key_request(payload: &str) -> Result<Option<String>, String> {
    const INVALID: &str = "invalid JSON: send {\"key\": \"...\"}";
    let value: serde_json::Value = serde_json::from_str(payload).map_err(|_| INVALID.to_string())?;
    match value {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::Object(map) => match map.get("key") {
            None => Ok(None),
            Some(serde_json::Value::Null) => Ok(None),
            Some(serde_json::Value::String(key)) => Ok(Some(key.clone())),
            Some(_) => Err(INVALID.to_string()),
        },
        _ => Err(INVALID.to_string()),
    }
}

/// Parsed `CREATE_API_KEY` payload: `{"name": "...", "key": "..."}` (both optional at parse time).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CreateApiKeyRequest {
    pub name: Option<String>,
    pub key: Option<String>,
}

pub(crate) fn parse_create_api_key_request(payload: &str) -> Result<CreateApiKeyRequest, String> {
    let value: serde_json::Value = serde_json::from_str(payload).map_err(|e| serde_json_error(&e))?;
    let map = match value {
        serde_json::Value::Null => return Ok(CreateApiKeyRequest::default()),
        serde_json::Value::Object(map) => map,
        _ => return Err("invalid JSON: expected a JSON object".to_string()),
    };
    let string_field = |name: &str| -> Result<Option<String>, String> {
        match map
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
        {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(serde_json::Value::String(value)) => Ok(Some(value.clone())),
            Some(_) => Err(format!("invalid JSON: {name} must be a string")),
        }
    };
    Ok(CreateApiKeyRequest {
        name: string_field("name")?,
        key: string_field("key")?,
    })
}

pub(crate) fn parse_revoke_api_key_request(payload: &str) -> Result<String, String> {
    let trimmed = payload.trim();
    if trimmed.is_empty() {
        return Err("say which API key to revoke: its name or id".to_string());
    }
    if trimmed.starts_with('{') {
        let value: serde_json::Value = serde_json::from_str(trimmed).map_err(|e| serde_json_error(&e))?;
        let map = match value {
            serde_json::Value::Object(map) => map,
            _ => return Err("invalid JSON: expected a JSON object".to_string()),
        };
        for field in ["idOrName", "id", "name"] {
            if let Some(found) = map
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(field))
                .map(|(_, value)| value)
            {
                match found {
                    serde_json::Value::String(text) => return Ok(text.trim().to_string()),
                    _ => return Err(format!("invalid JSON: {field} must be a string")),
                }
            }
        }
        return Err("say which API key to revoke: its name or id".to_string());
    }
    if trimmed.starts_with('"') {
        if let Ok(serde_json::Value::String(text)) = serde_json::from_str::<serde_json::Value>(trimmed) {
            return Ok(text.trim().to_string());
        }
    }
    Ok(trimmed.to_string())
}

/// Parses the optional port of `PORTS` (empty or `0` means every port).
pub(crate) fn parse_optional_port(payload: &str) -> Result<Option<u16>, String> {
    let trimmed = payload.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    match trimmed.parse::<u16>() {
        Ok(0) => Ok(None),
        Ok(port) => Ok(Some(port)),
        Err(_) => Err("port must be a number from 1 to 65535".to_string()),
    }
}

/// Parses a `CONNECTION_HISTORY` payload: empty for defaults, a number of days, or a JSON query.
pub(crate) fn parse_connection_history_query(payload: &str) -> Result<ConnectionHistoryQuery, String> {
    let trimmed = payload.trim();
    if trimmed.is_empty() {
        return Ok(ConnectionHistoryQuery::default().normalized());
    }
    if trimmed.starts_with('{') {
        let query: ConnectionHistoryQuery = serde_json::from_str(trimmed)
            .map_err(|e| format!("connection history query isn't valid: {e}"))?;
        return Ok(query.normalized());
    }
    if let Ok(days) = trimmed.parse::<i32>() {
        return Ok(ConnectionHistoryQuery { days, ..Default::default() }.normalized());
    }
    Err("connection history query must be JSON or a number of days".to_string())
}

/// Parses a `HOSTS` payload: empty for defaults, a number of days, or a JSON query.
pub(crate) fn parse_host_history_query(payload: &str) -> Result<HostHistoryQuery, String> {
    let trimmed = payload.trim();
    if trimmed.is_empty() {
        return Ok(HostHistoryQuery::default().normalized());
    }
    if trimmed.starts_with('{') {
        let query: HostHistoryQuery = serde_json::from_str(trimmed)
            .map_err(|e| format!("host history query isn't valid: {e}"))?;
        return Ok(query.normalized());
    }
    if let Ok(days) = trimmed.parse::<i32>() {
        return Ok(HostHistoryQuery { days, ..Default::default() }.normalized());
    }
    Err("host history query must be JSON or a number of days".to_string())
}

/// Parses `{"enabled": bool}` for the new-app alerts toggle.
pub(crate) fn parse_new_app_alerts_request(payload: &str) -> Result<bool, String> {
    let value: serde_json::Value = serde_json::from_str(payload.trim())
        .map_err(|e| format!("invalid notification settings: {e}"))?;
    value
        .get("enabled")
        .and_then(|v| v.as_bool())
        .ok_or_else(|| "give {\"enabled\": true} or {\"enabled\": false}".to_string())
}

/// Parses `{"ip": "...", "name": "..."}` for setting or removing an IP's friendly name.
pub(crate) fn parse_ip_name_request(payload: &str) -> Result<(String, String), String> {
    let value: serde_json::Value = serde_json::from_str(payload.trim())
        .map_err(|e| format!("invalid IP name: {e}"))?;
    let ip = value
        .get("ip")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| "give {\"ip\": \"192.168.1.10\", \"name\": \"Home server\"}".to_string())?;
    let name = value.get("name").and_then(|v| v.as_str()).unwrap_or("");
    Ok((ip.to_string(), name.to_string()))
}

/// Parses a `URL_LOG` payload: empty for defaults, or a JSON query.
pub(crate) fn parse_url_log_query(payload: &str) -> Result<UrlLogQuery, String> {
    let trimmed = payload.trim();
    if trimmed.is_empty() {
        return Ok(UrlLogQuery::default());
    }
    let query: UrlLogQuery = serde_json::from_str(trimmed)
        .map_err(|e| format!("invalid URL log query: {e}"))?;
    Ok(query.normalized())
}

/// Parses `{"urlLogging": bool}` (also accepts `{"enabled": bool}`) for the advanced toggle.
pub(crate) fn parse_url_log_settings_change(payload: &str) -> Result<UrlLogSettingsChange, String> {
    let value: serde_json::Value = serde_json::from_str(payload.trim())
        .map_err(|e| format!("invalid URL logging settings: {e}"))?;
    let enabled = value
        .get("urlLogging")
        .or_else(|| value.get("enabled"))
        .and_then(|v| v.as_bool())
        .ok_or_else(|| "give {\"urlLogging\": true} or {\"urlLogging\": false}".to_string())?;
    Ok(UrlLogSettingsChange {
        url_logging: Some(enabled),
    })
}

/// Parses a `LATENCY_HISTORY` payload: empty or a number of hours, or `{"hours": N}`.
pub(crate) fn parse_latency_hours(payload: &str) -> Result<i32, String> {
    let trimmed = payload.trim();
    if trimmed.is_empty() {
        return Ok(24);
    }
    if trimmed.starts_with('{') {
        let value: serde_json::Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("latency query isn't valid JSON: {e}"))?;
        let hours = value.get("hours").and_then(|v| v.as_i64()).unwrap_or(24);
        return Ok(hours.clamp(1, 24 * 365) as i32);
    }
    let hours = trimmed
        .parse::<i32>()
        .map_err(|_| "hours must be a number from 1 to 8760".to_string())?;
    Ok(hours.clamp(1, 24 * 365))
}

/// Parses `{"enabled": bool}` with field names in any case (as `AskModeRequest` uses AnyCase).
/// The fields of a `PUT /api/v1/ask` or `SET_ASK_MODE` body. 1.3.1 adds `askWhenMetered` beside
/// `enabled`; either may be sent alone.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct AskModeRequest {
    pub enabled: Option<bool>,
    pub ask_when_metered: Option<bool>,
}

pub(crate) fn parse_ask_mode_request(payload: &str) -> Result<AskModeRequest, String> {
    let value: serde_json::Value = serde_json::from_str(payload).map_err(|e| serde_json_error(&e))?;
    let map = match value {
        serde_json::Value::Null => return Ok(AskModeRequest::default()),
        serde_json::Value::Object(map) => map,
        _ => return Err("invalid JSON: expected a JSON object".to_string()),
    };
    let flag = |name: &str| -> Result<Option<bool>, String> {
        match map
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
        {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(serde_json::Value::Bool(value)) => Ok(Some(*value)),
            Some(_) => Err(format!("invalid JSON: {name} must be true or false")),
        }
    };
    Ok(AskModeRequest {
        enabled: flag("enabled")?,
        ask_when_metered: flag("askWhenMetered")?,
    })
}

/// Parses an `AskAnswer` with field names in any case.
pub(crate) fn parse_ask_answer(payload: &str) -> Result<Option<AskAnswer>, String> {
    let value: serde_json::Value = serde_json::from_str(payload).map_err(|e| serde_json_error(&e))?;
    let map = match value {
        serde_json::Value::Null => return Ok(None),
        serde_json::Value::Object(map) => map,
        _ => return Err("invalid JSON: expected a JSON object".to_string()),
    };
    let find = |name: &str| -> Option<&serde_json::Value> {
        map.iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    };
    let mut answer = AskAnswer::default();
    if let Some(raw) = find("id") {
        match raw {
            serde_json::Value::Null => return Err("invalid JSON: id must be a GUID".to_string()),
            serde_json::Value::String(text) => {
                answer.id = Uuid::parse_str(text)
                    .map_err(|_| "invalid JSON: id is not a valid GUID".to_string())?;
            }
            _ => return Err("invalid JSON: id must be a GUID".to_string()),
        }
    }
    if let Some(raw) = find("choice") {
        if raw.is_null() {
            return Err("invalid JSON: choice must be Allow, AllowOnce, Block or Limit".to_string());
        }
        answer.choice = serde_json::from_value::<AskChoice>(raw.clone())
            .map_err(|e| serde_json_error(&e))?;
    }
    for (name, target) in [
        ("downloadBytesPerSecond", &mut answer.download_bytes_per_second),
        ("uploadBytesPerSecond", &mut answer.upload_bytes_per_second),
    ] {
        if let Some(raw) = find(name) {
            let Some(number) = raw.as_i64() else {
                return Err(format!("invalid JSON: {name} must be a whole number"));
            };
            *target = number;
        }
    }
    Ok(Some(answer))
}

pub(crate) fn find_profile(state: &ProfilesState, name: &str) -> Option<String> {
    let trimmed = name.trim();
    state
        .profiles
        .iter()
        .find(|profile| profile.eq_ignore_ascii_case(trimmed))
        .cloned()
}

fn validate_rule(rule: &BandwidthRule) -> Result<(), BackendError> {
    let has_name = rule
        .process_name
        .as_deref()
        .is_some_and(|v| !v.trim().is_empty());
    let has_path = rule
        .process_path
        .as_deref()
        .is_some_and(|v| !v.trim().is_empty());
    let has_service = rule
        .service_name
        .as_deref()
        .is_some_and(|v| !v.trim().is_empty());
    if !has_name && !has_path && !has_service {
        return Err(BackendError::invalid(
            "A rule needs a ProcessName or ProcessPath (or a ServiceName).",
        ));
    }
    Ok(())
}

/// Simple in-memory [`ServiceBackend`] used by tests, examples and hosts that only need the
/// front ends to work without the packet engine. It implements rule and alert CRUD, the
/// whole-PC limit, Ask mode, pause/resume status and hooks for stats, plugins, verification,
/// GeoIP and API key settings.
pub struct InMemoryBackend {
    rules: RwLock<Vec<BandwidthRule>>,
    alert_rules: RwLock<Vec<BandwidthAlertRule>>,
    alert_events: RwLock<Vec<BandwidthAlertEvent>>,
    plugins: RwLock<Vec<PluginManifest>>,
    plugin_manager: RwLock<Option<Arc<PluginManager>>>,
    quotas: RwLock<Vec<QuotaState>>,
    connection_log: RwLock<Vec<ConnectionLogEntry>>,
    open_connections: RwLock<Vec<OpenConnection>>,
    ask_status: RwLock<AskStatus>,
    pc_limit: RwLock<WholePcLimit>,
    diagnostics: RwLock<DiagnosticInfo>,
    snapshot: RwLock<TrafficSnapshot>,
    processes: RwLock<Vec<ProcessTrafficInfo>>,
    stats: RwLock<Option<Arc<TrafficStatsDb>>>,
    verifier: RwLock<Option<Arc<dyn crate::security::IProcessVerifier>>>,
    geoip: RwLock<Option<Arc<dyn crate::geo::IGeoIpResolver>>>,
    api_keys: RwLock<Option<Arc<ApiKeySettings>>>,
    changes_refused: RwLock<Option<String>>,
    engine_control: AtomicBool,
    save_problems: SaveProblems,
    history: RwLock<HistoryRetention>,
    profiles: RwLock<ProfilesState>,
    profile_choice: RwLock<ProfileChoice>,
    auto_pause: RwLock<AutoPauseConfig>,
    metered_networks: RwLock<MeteredNetworks>,
    ask_when_metered: AtomicBool,
    new_app_alerts: RwLock<NewAppAlertsStatus>,
    ip_names: RwLock<BTreeMap<String, String>>,
    url_log: RwLock<Vec<UrlLogEntry>>,
    url_logging: AtomicBool,
    virus_total_keys: RwLock<Option<Arc<VirusTotalKeySettings>>>,
}

impl Default for InMemoryBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryBackend {
    pub fn new() -> Self {
        let mut diag = DiagnosticInfo::new();
        diag.running = true;
        diag.started_at = chrono::Utc::now();
        Self {
            rules: RwLock::new(Vec::new()),
            alert_rules: RwLock::new(Vec::new()),
            alert_events: RwLock::new(Vec::new()),
            plugins: RwLock::new(Vec::new()),
            plugin_manager: RwLock::new(None),
            quotas: RwLock::new(Vec::new()),
            connection_log: RwLock::new(Vec::new()),
            open_connections: RwLock::new(Vec::new()),
            ask_status: RwLock::new(AskStatus::default()),
            pc_limit: RwLock::new(WholePcLimit::OFF),
            diagnostics: RwLock::new(diag),
            snapshot: RwLock::new(TrafficSnapshot::default()),
            processes: RwLock::new(Vec::new()),
            stats: RwLock::new(None),
            verifier: RwLock::new(None),
            geoip: RwLock::new(None),
            api_keys: RwLock::new(None),
            changes_refused: RwLock::new(None),
            engine_control: AtomicBool::new(true),
            save_problems: SaveProblems::new(),
            history: RwLock::new(HistoryRetention::DEFAULT),
            profiles: RwLock::new(ProfilesState::default()),
            profile_choice: RwLock::new(ProfileChoice::new(ProfileChooser::Nothing)),
            auto_pause: RwLock::new(AutoPauseConfig::default()),
            metered_networks: RwLock::new(MeteredNetworks::default()),
            ask_when_metered: AtomicBool::new(false),
            new_app_alerts: RwLock::new(NewAppAlertsStatus::default()),
            ip_names: RwLock::new(BTreeMap::new()),
            url_log: RwLock::new(Vec::new()),
            url_logging: AtomicBool::new(false),
            virus_total_keys: RwLock::new(None),
        }
    }

    pub fn with_stats(self, stats: Arc<TrafficStatsDb>) -> Self {
        *self.stats.write() = Some(stats);
        self
    }

    pub fn with_api_key_settings(self, settings: Arc<ApiKeySettings>) -> Self {
        *self.api_keys.write() = Some(settings);
        self
    }

    pub fn with_virus_total_key_settings(self, settings: Arc<VirusTotalKeySettings>) -> Self {
        *self.virus_total_keys.write() = Some(settings);
        self
    }

    pub fn with_plugin_manager(self, manager: Arc<PluginManager>) -> Self {
        *self.plugin_manager.write() = Some(manager);
        self
    }

    pub fn with_verifier(self, verifier: Arc<dyn crate::security::IProcessVerifier>) -> Self {
        *self.verifier.write() = Some(verifier);
        self
    }

    pub fn with_geoip(self, resolver: Arc<dyn crate::geo::IGeoIpResolver>) -> Self {
        *self.geoip.write() = Some(resolver);
        self
    }

    pub fn with_engine_control(self, available: bool) -> Self {
        self.engine_control.store(available, Ordering::SeqCst);
        self
    }

    pub fn set_diagnostics(&self, diagnostics: DiagnosticInfo) {
        *self.diagnostics.write() = diagnostics;
    }
    pub fn set_snapshot(&self, snapshot: TrafficSnapshot) {
        *self.snapshot.write() = snapshot;
    }
    pub fn set_processes(&self, processes: Vec<ProcessTrafficInfo>) {
        *self.processes.write() = processes;
    }
    pub fn set_alert_rules(&self, rules: Vec<BandwidthAlertRule>) {
        *self.alert_rules.write() = rules;
    }
    pub fn set_alert_events(&self, events: Vec<BandwidthAlertEvent>) {
        *self.alert_events.write() = events;
    }
    pub fn set_plugins(&self, plugins: Vec<PluginManifest>) {
        *self.plugins.write() = plugins;
    }
    pub fn set_quotas(&self, quotas: Vec<QuotaState>) {
        *self.quotas.write() = quotas;
    }
    pub fn set_connection_log(&self, entries: Vec<ConnectionLogEntry>) {
        *self.connection_log.write() = entries;
    }
    pub fn set_open_connections(&self, connections: Vec<OpenConnection>) {
        *self.open_connections.write() = connections;
    }
    pub fn set_ask_status(&self, status: AskStatus) {
        self.ask_when_metered.store(status.ask_when_metered, Ordering::SeqCst);
        *self.ask_status.write() = status;
    }
    pub fn set_pc_limit_value(&self, limit: WholePcLimit) {
        *self.pc_limit.write() = limit;
    }
    pub fn set_changes_refused(&self, reason: Option<&str>) {
        *self.changes_refused.write() = reason.map(str::to_string);
    }

    /// The whole setup as a backup holds it, for tests and restore previews.
    pub fn current_backup(&self) -> SetupBackup {
        SetupBackup {
            version: crate::storage::setup_backup::CURRENT_VERSION,
            rules: Some(self.rules()),
            alerts: Some(self.alert_rules()),
            profiles: Some(
                serde_json::to_value(&*self.profiles.read()).unwrap_or(serde_json::Value::Null),
            ),
            pc_limit: Some(*self.pc_limit.read()),
            auto_pause: Some(
                serde_json::to_value(&*self.auto_pause.read()).unwrap_or(serde_json::Value::Null),
            ),
            ask_mode: Some(crate::storage::state_file_store::AskModeFile {
                enabled: self.ask_status.read().enabled,
                ask_when_metered: self.ask_when_metered.load(Ordering::SeqCst),
            }),
            metered_networks: Some(
                serde_json::to_value(&*self.metered_networks.read())
                    .unwrap_or(serde_json::Value::Null),
            ),
        }
    }

    pub fn set_history_retention_value(&self, retention: HistoryRetention) {
        *self.history.write() = retention;
    }
    pub fn set_profiles_value(&self, state: ProfilesState) {
        *self.profiles.write() = state.normalized();
    }
    pub fn set_auto_pause_value(&self, config: AutoPauseConfig) {
        *self.auto_pause.write() = config.normalized();
    }
    pub fn set_metered_networks_value(&self, networks: MeteredNetworks) {
        *self.metered_networks.write() = networks.normalized();
    }
}

impl ServiceBackend for InMemoryBackend {
    fn new_app_alerts(&self) -> NewAppAlertsStatus {
        self.new_app_alerts.read().clone()
    }

    fn set_new_app_alerts(&self, enabled: bool) -> Result<NewAppAlertsStatus, BackendError> {
        let mut status = self.new_app_alerts.write();
        status.enabled = enabled;
        Ok(status.clone())
    }

    fn ip_names(&self) -> IpNamesStatus {
        let names = self.ip_names.read();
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

    fn set_ip_name(&self, ip: &str, name: &str) -> Result<IpNamesStatus, BackendError> {
        let ip = normalize_ip_name_ip(ip).map_err(BackendError::invalid)?;
        let trimmed = name.trim();
        let mut names = self.ip_names.write();
        if trimmed.is_empty() {
            names.remove(&ip);
        } else {
            let label = normalize_ip_name_label(trimmed).map_err(BackendError::invalid)?;
            if !names.contains_key(&ip) && names.len() >= MAX_IP_NAMES {
                return Err(BackendError::invalid(format!(
                    "at most {MAX_IP_NAMES} IP names can be saved"
                )));
            }
            names.insert(ip, label);
        }
        drop(names);
        Ok(self.ip_names())
    }

    fn url_log(&self, query: UrlLogQuery) -> Result<UrlLogStatus, BackendError> {
        let query = query.normalized();
        let entries = self.url_log.read();
        let mut entries: Vec<UrlLogEntry> = entries
            .iter()
            .filter(|entry| {
                query
                    .direction
                    .as_deref()
                    .is_none_or(|direction| entry.direction.eq_ignore_ascii_case(direction))
            })
            .filter(|entry| {
                query
                    .process
                    .as_deref()
                    .is_none_or(|process| entry.process_name.eq_ignore_ascii_case(process))
            })
            .filter(|entry| {
                query.search.as_deref().is_none_or(|search| {
                    let needle = search.to_lowercase();
                    entry.host.to_lowercase().contains(&needle)
                        || entry.url.to_lowercase().contains(&needle)
                        || entry.process_name.to_lowercase().contains(&needle)
                        || entry.remote_endpoint.to_lowercase().contains(&needle)
                })
            })
            .cloned()
            .collect();
        entries.sort_by(|a, b| b.timestamp.cmp(&a.timestamp).then(b.sequence.cmp(&a.sequence)));
        entries.truncate(query.limit);
        Ok(UrlLogStatus {
            enabled: self.url_logging.load(Ordering::SeqCst),
            entries,
        })
    }

    fn set_url_logging(
        &self,
        change: UrlLogSettingsChange,
    ) -> Result<UrlLogSettings, BackendError> {
        let current = UrlLogSettings {
            url_logging: self.url_logging.load(Ordering::SeqCst),
        };
        let settings = change.apply_to(current);
        self.url_logging.store(settings.url_logging, Ordering::SeqCst);
        Ok(settings)
    }

    fn clear_url_log(&self) -> Result<bool, BackendError> {
        self.url_log.write().clear();
        Ok(true)
    }

    fn diagnostics(&self) -> DiagnosticInfo {
        let mut diag = self.diagnostics.read().clone();
        let profiles = self.profiles.read().clone();
        let active_profile = profiles.active_profile.clone();
        diag.network = self.metered_networks.read().apply_to(diag.network);
        let now = chrono::Utc::now();
        diag.active_rules = self
            .rules
            .read()
            .iter()
            .filter(|rule| {
                rule.is_active_for(now, diag.network.as_ref(), &active_profile)
            })
            .count() as i32;
        diag.active_profile = active_profile;
        diag.profile_choice = Some(self.profile_choice.read().clone());
        diag.changes_refused = self.changes_refused.read().clone();
        if diag.problem.is_none() {
            diag.problem = self.save_problems.newest();
        }
        let kept = *self.history.read();
        diag.stats_retention_days = kept.daily_days;
        diag.stats_hourly_retention_days = kept.hourly_days;
        if let Some(settings) = self.virus_total_keys.read().clone() {
            settings.options().describe(&mut diag);
        }
        diag
    }

    fn snapshot(&self) -> TrafficSnapshot {
        self.snapshot.read().clone()
    }

    fn processes(&self) -> Vec<ProcessTrafficInfo> {
        self.processes.read().clone()
    }

    fn rules(&self) -> Vec<BandwidthRule> {
        self.rules.read().clone()
    }

    fn add_rule(&self, mut rule: BandwidthRule) -> Result<BandwidthRule, BackendError> {
        validate_rule(&rule)?;
        if rule.id.is_nil() {
            rule.id = Uuid::new_v4();
        }
        let mut rules = self.rules.write();
        rules.retain(|existing| existing.id != rule.id);
        rules.push(rule.clone());
        Ok(rule)
    }

    fn update_rule(&self, rule: BandwidthRule) -> Result<bool, BackendError> {
        validate_rule(&rule)?;
        let mut rules = self.rules.write();
        let Some(slot) = rules.iter_mut().find(|existing| existing.id == rule.id) else {
            return Ok(false);
        };
        *slot = rule;
        Ok(true)
    }

    fn remove_rule(&self, id: Uuid) {
        self.rules.write().retain(|rule| rule.id != id);
    }

    fn import_rules(&self, json: &str, replace: bool) -> Result<(), BackendError> {
        let parsed: Vec<Option<BandwidthRule>> = serde_json::from_str(json).map_err(|e| {
            BackendError::invalid(format!("invalid JSON: {}", enrich_json_message(&e.to_string())))
        })?;
        if parsed.iter().any(Option::is_none) {
            return Err(BackendError::invalid("A rule in the list is empty."));
        }
        let mut rules: Vec<BandwidthRule> = parsed.into_iter().flatten().collect();
        for rule in &rules {
            validate_rule(rule)?;
        }
        for rule in &mut rules {
            if rule.id.is_nil() {
                rule.id = Uuid::new_v4();
            }
        }
        let mut existing = self.rules.write();
        if replace {
            existing.clear();
        }
        for rule in rules {
            if let Some(slot) = existing.iter_mut().find(|r| r.id == rule.id) {
                *slot = rule;
            } else {
                existing.push(rule);
            }
        }
        Ok(())
    }

    fn export_rules(&self) -> Result<String, BackendError> {
        serde_json::to_string_pretty(&*self.rules.read())
            .map_err(|e| BackendError::internal(e.to_string()))
    }

    fn group_names(&self) -> Vec<String> {
        let mut seen = Vec::new();
        let mut names = Vec::new();
        for rule in self.rules.read().iter() {
            if let Some(group) = rule.group_name.as_deref().map(str::trim).filter(|g| !g.is_empty()) {
                let key = group.to_lowercase();
                if !seen.contains(&key) {
                    seen.push(key);
                    names.push(group.to_string());
                }
            }
        }
        names.sort();
        names
    }

    fn rules_by_group(&self, group_name: &str) -> Vec<BandwidthRule> {
        self.rules
            .read()
            .iter()
            .filter(|rule| {
                rule.group_name
                    .as_deref()
                    .is_some_and(|group| group.eq_ignore_ascii_case(group_name))
            })
            .cloned()
            .collect()
    }

    fn stats_hourly(
        &self,
        process_name: Option<&str>,
        hours: i32,
    ) -> Result<Vec<TrafficStatEntry>, BackendError> {
        let stats = self
            .stats
            .read()
            .clone()
            .ok_or_else(|| BackendError::unavailable("stats unavailable"))?;
        stats
            .get_hourly_stats(process_name, hours)
            .map_err(|e| BackendError::internal(e.to_string()))
    }

    fn stats_daily(
        &self,
        process_name: Option<&str>,
        days: i32,
    ) -> Result<Vec<TrafficStatEntry>, BackendError> {
        let stats = self
            .stats
            .read()
            .clone()
            .ok_or_else(|| BackendError::unavailable("stats unavailable"))?;
        stats
            .get_daily_stats(process_name, days)
            .map_err(|e| BackendError::internal(e.to_string()))
    }

    fn stats_top(&self, days: i32, limit: i32) -> Result<Vec<ProcessTotalEntry>, BackendError> {
        let stats = self
            .stats
            .read()
            .clone()
            .ok_or_else(|| BackendError::unavailable("stats unavailable"))?;
        stats
            .get_top_processes(days, limit)
            .map_err(|e| BackendError::internal(e.to_string()))
    }

    fn quotas(&self) -> Vec<QuotaState> {
        self.quotas.read().clone()
    }

    fn connection_log(&self) -> Vec<ConnectionLogEntry> {
        self.connection_log.read().clone()
    }

    fn open_connections(&self, process_id: Option<u32>) -> Vec<OpenConnection> {
        let connections = self.open_connections.read();
        connections
            .iter()
            .filter(|c| process_id.is_none_or(|id| c.process_id == id))
            .cloned()
            .collect()
    }

    fn close_connection(&self, connection: &OpenConnection) -> Result<bool, BackendError> {
        if !self.engine_control.load(Ordering::SeqCst) {
            return Err(BackendError::unavailable("engine control unavailable"));
        }
        let mut open = self.open_connections.write();
        let before = open.len();
        open.retain(|candidate| {
            !(candidate.process_id == connection.process_id
                && candidate.protocol.eq_ignore_ascii_case(&connection.protocol)
                && candidate.local_address.eq_ignore_ascii_case(&connection.local_address)
                && candidate.local_port == connection.local_port
                && candidate.remote_address.eq_ignore_ascii_case(&connection.remote_address)
                && candidate.remote_port == connection.remote_port)
        });
        Ok(open.len() != before)
    }

    fn ask_status(&self) -> AskStatus {
        self.ask_status.read().clone()
    }

    fn set_ask_mode(&self, enabled: bool) -> Result<AskStatus, BackendError> {
        if !self.engine_control.load(Ordering::SeqCst) {
            return Err(BackendError::unavailable("engine control unavailable"));
        }
        let mut status = self.ask_status.write();
        status.enabled = enabled;
        Ok(status.clone())
    }

    fn set_ask_when_metered(&self, on: bool) -> Result<AskStatus, BackendError> {
        if !self.engine_control.load(Ordering::SeqCst) {
            return Err(BackendError::unavailable("engine control unavailable"));
        }
        self.ask_when_metered.store(on, Ordering::SeqCst);
        let mut status = self.ask_status.write();
        status.ask_when_metered = on;
        status.on_for_metered = on && status.enabled;
        Ok(status.clone())
    }

    fn answer_ask(&self, answer: AskAnswer) -> Result<AskStatus, BackendError> {
        if !self.engine_control.load(Ordering::SeqCst) {
            return Err(BackendError::unavailable("engine control unavailable"));
        }
        let mut status = self.ask_status.write();
        let Some(index) = status.pending.iter().position(|prompt| prompt.id == answer.id) else {
            return Err(BackendError::not_found(
                "That program isn't waiting for an answer anymore.",
            ));
        };
        if let Some(refused) = self.changes_refused.read().clone() {
            if answer.choice != AskChoice::AllowOnce {
                return Err(BackendError::unavailable(refused));
            }
        }
        if answer.choice == AskChoice::Limit
            && answer.download_bytes_per_second <= 0
            && answer.upload_bytes_per_second <= 0
        {
            return Err(BackendError::invalid(
                "A Limit answer needs a download or upload rate.",
            ));
        }
        status.pending.remove(index);
        Ok(status.clone())
    }

    fn alert_rules(&self) -> Vec<BandwidthAlertRule> {
        self.alert_rules.read().clone()
    }

    fn add_alert_rule(&self, mut rule: BandwidthAlertRule) -> Result<(), BackendError> {
        if rule.id.is_nil() {
            rule.id = Uuid::new_v4();
        }
        let mut rules = self.alert_rules.write();
        rules.retain(|existing| existing.id != rule.id);
        rules.push(rule);
        Ok(())
    }

    fn update_alert_rule(&self, rule: BandwidthAlertRule) -> Result<(), BackendError> {
        self.add_alert_rule(rule)
    }

    fn remove_alert_rule(&self, id: Uuid) {
        self.alert_rules.write().retain(|rule| rule.id != id);
    }

    fn alert_events(&self, limit: usize) -> Vec<BandwidthAlertEvent> {
        let events = self.alert_events.read();
        let start = events.len().saturating_sub(limit);
        events[start..].to_vec()
    }

    fn plugins(&self) -> Vec<PluginManifest> {
        if let Some(manager) = self.plugin_manager.read().clone() {
            return manager.get_plugins();
        }
        self.plugins.read().clone()
    }

    fn reload_plugins(&self) -> Vec<PluginManifest> {
        if let Some(manager) = self.plugin_manager.read().clone() {
            return manager.reload();
        }
        self.plugins.read().clone()
    }

    fn verify_process(&self, process_path: &str) -> Result<ProcessVerificationInfo, BackendError> {
        if let Some(verifier) = self.verifier.read().clone() {
            return Ok(verifier.verify_file(process_path));
        }
        Ok(ProcessVerificationInfo {
            source: "VirusTotal".to_string(),
            process_path: Some(process_path.to_string()),
            status: ProcessVerificationStatus::NotConfigured,
            error: Some("VirusTotal verification is not configured".to_string()),
            checked_at: chrono::Utc::now(),
            ..Default::default()
        })
    }

    fn verification_cache(&self) -> Vec<ProcessVerificationInfo> {
        self.verifier
            .read()
            .clone()
            .map(|verifier| verifier.get_cached_results())
            .unwrap_or_default()
    }

    fn geoip(&self, ip: IpAddr) -> Result<GeoIpInfo, BackendError> {
        if let Some(resolver) = self.geoip.read().clone() {
            return Ok(resolver.resolve(ip));
        }
        Ok(GeoIpInfo {
            ip_address: Some(ip.to_string()),
            status: GeoIpStatus::Disabled,
            error: Some("GeoIP lookup is disabled".to_string()),
            checked_at: chrono::Utc::now(),
            ..Default::default()
        })
    }

    fn geoip_cache(&self) -> Vec<GeoIpInfo> {
        self.geoip
            .read()
            .clone()
            .map(|resolver| resolver.get_cached_results())
            .unwrap_or_default()
    }

    fn pc_limit(&self) -> WholePcLimit {
        *self.pc_limit.read()
    }

    fn set_pc_limit(&self, limit: WholePcLimit) -> Result<WholePcLimit, BackendError> {
        if !self.engine_control.load(Ordering::SeqCst) {
            return Err(BackendError::unavailable("engine control unavailable"));
        }
        if let Some(problem) = limit.problem() {
            return Err(BackendError::invalid(problem));
        }
        *self.pc_limit.write() = limit;
        Ok(limit)
    }

    fn change_pc_limit(&self, change: WholePcLimitChange) -> Result<WholePcLimit, BackendError> {
        if !self.engine_control.load(Ordering::SeqCst) {
            return Err(BackendError::unavailable("engine control unavailable"));
        }
        let mut current = self.pc_limit.write();
        let next = change.apply_to(*current);
        if let Some(problem) = next.problem() {
            return Err(BackendError::invalid(problem));
        }
        *current = next;
        Ok(next)
    }

    fn pause(&self, stay_paused: bool) -> Result<DiagnosticInfo, BackendError> {
        if !self.engine_control.load(Ordering::SeqCst) {
            return Err(BackendError::unavailable("engine control unavailable"));
        }
        let mut diag = self.diagnostics.write();
        diag.paused = true;
        diag.stay_paused = stay_paused;
        diag.running = false;
        diag.engine_error = None;
        Ok(diag.clone())
    }

    fn resume(&self) -> Result<DiagnosticInfo, BackendError> {
        if !self.engine_control.load(Ordering::SeqCst) {
            return Err(BackendError::unavailable("engine control unavailable"));
        }
        let mut diag = self.diagnostics.write();
        diag.paused = false;
        diag.stay_paused = false;
        diag.running = true;
        Ok(diag.clone())
    }

    fn auto_pause_config(&self) -> AutoPauseConfig {
        self.auto_pause.read().clone()
    }

    fn set_auto_pause_config(
        &self,
        config: AutoPauseConfig,
    ) -> Result<AutoPauseConfig, BackendError> {
        let normalized = config.normalized();
        *self.auto_pause.write() = normalized.clone();
        Ok(normalized)
    }

    fn metered_networks(&self) -> MeteredNetworks {
        self.metered_networks.read().clone()
    }

    fn set_metered_networks(
        &self,
        networks: MeteredNetworks,
    ) -> Result<MeteredNetworks, BackendError> {
        let normalized = networks.normalized();
        *self.metered_networks.write() = normalized.clone();
        Ok(normalized)
    }

    fn profiles(&self) -> ProfilesSnapshot {
        let state = self.profiles.read().clone();
        let active = state.active_profile.clone();
        build_profiles_snapshot(
            &state,
            &active,
            self.profile_choice.read().clone(),
            &self.rules.read(),
        )
    }

    fn create_profile(&self, raw_name: &str) -> Result<ProfilesSnapshot, BackendError> {
        let name = ProfilesState::try_normalize_name(raw_name).map_err(BackendError::invalid)?;
        {
            let mut state = self.profiles.write();
            if state
                .profiles
                .iter()
                .any(|profile| profile.eq_ignore_ascii_case(&name))
            {
                return Err(BackendError::invalid(format!(
                    "Profile \"{name}\" already exists."
                )));
            }
            if state.profiles.len() >= ProfilesState::MAX_PROFILES {
                return Err(BackendError::invalid(format!(
                    "Cannot create more than {} profiles.",
                    ProfilesState::MAX_PROFILES
                )));
            }
            state.profiles.push(name);
        }
        Ok(self.profiles())
    }

    fn switch_profile(&self, raw_name: &str) -> Result<ProfilesSnapshot, BackendError> {
        let name = ProfilesState::try_normalize_name(raw_name).map_err(BackendError::invalid)?;
        {
            let mut state = self.profiles.write();
            let Some(found) = find_profile(&state, &name) else {
                return Err(BackendError::not_found(format!(
                    "Profile \"{name}\" does not exist."
                )));
            };
            state.active_profile = found;
            state.automatic = Some(false);
        }
        *self.profile_choice.write() = ProfileChoice::new(ProfileChooser::Hand);
        Ok(self.profiles())
    }

    fn use_automatic_profile(&self) -> Result<ProfilesSnapshot, BackendError> {
        {
            let mut state = self.profiles.write();
            state.automatic = Some(true);
        }
        *self.profile_choice.write() = ProfileChoice::new(ProfileChooser::Nothing);
        Ok(self.profiles())
    }

    fn delete_profile(&self, raw_name: &str) -> Result<ProfilesSnapshot, BackendError> {
        let name = ProfilesState::try_normalize_name(raw_name).map_err(BackendError::invalid)?;
        if ProfilesState::is_default_name(&name) {
            return Err(BackendError::invalid(format!(
                "The {} profile cannot be deleted.",
                ProfilesState::DEFAULT_PROFILE_NAME
            )));
        }
        {
            let mut state = self.profiles.write();
            let Some(removed) = find_profile(&state, &name) else {
                return Err(BackendError::not_found(format!(
                    "Profile \"{name}\" does not exist."
                )));
            };
            state.profiles.retain(|profile| profile != &removed);
            state.triggers.remove(&removed);
            state.pc_limits.remove(&removed);
            if state.active_profile.eq_ignore_ascii_case(&removed) {
                state.active_profile = ProfilesState::DEFAULT_PROFILE_NAME.to_string();
                state.automatic = Some(true);
            }
        }
        Ok(self.profiles())
    }

    fn set_profile_triggers(
        &self,
        raw_name: &str,
        json: &str,
    ) -> Result<ProfilesSnapshot, BackendError> {
        let name = ProfilesState::try_normalize_name(raw_name).map_err(BackendError::invalid)?;
        {
            let mut state = self.profiles.write();
            let Some(found) = find_profile(&state, &name) else {
                return Err(BackendError::not_found(format!(
                    "Profile \"{name}\" does not exist."
                )));
            };
            let current = state.triggers_of(&found);
            let triggers = ProfileTriggers::apply(json, &current).map_err(BackendError::invalid)?;
            state.triggers.insert(found, triggers);
        }
        Ok(self.profiles())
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
        {
            let mut state = self.profiles.write();
            let Some(found) = find_profile(&state, &name) else {
                return Err(BackendError::not_found(format!(
                    "Profile \"{name}\" does not exist."
                )));
            };
            match limit {
                None => {
                    state.pc_limits.remove(&found);
                }
                Some(limit) => {
                    state.pc_limits.insert(found, limit);
                }
            }
        }
        Ok(self.profiles())
    }

    fn active_profile(&self) -> String {
        self.profiles.read().active_profile.clone()
    }

    fn pc_limit_suggestion(&self) -> Result<PcLimitSuggestion, BackendError> {
        let stats = self
            .stats
            .read()
            .clone()
            .ok_or_else(|| BackendError::unavailable("stats unavailable"))?;
        stats
            .suggest_pc_limit()
            .map_err(|e| BackendError::internal(e.to_string()))
    }

    fn has_virus_total_key_settings(&self) -> bool {
        self.virus_total_keys.read().is_some()
    }

    fn set_virus_total_key(&self, key: Option<&str>) -> Result<String, BackendError> {
        let settings = self
            .virus_total_keys
            .read()
            .clone()
            .ok_or_else(|| BackendError::unavailable("VirusTotal key settings unavailable"))?;
        match settings.set(key) {
            Ok(message) => Ok(message),
            Err(VirusTotalKeyError::Invalid(message)) => Err(BackendError::invalid(message)),
            Err(VirusTotalKeyError::Storage(message)) => Err(BackendError::unavailable(format!(
                "couldn't save the key: {message}"
            ))),
        }
    }

    fn clear_virus_total_key(&self) -> Result<String, BackendError> {
        let settings = self
            .virus_total_keys
            .read()
            .clone()
            .ok_or_else(|| BackendError::unavailable("VirusTotal key settings unavailable"))?;
        match settings.clear() {
            Ok(message) => Ok(message),
            Err(VirusTotalKeyError::Invalid(message)) => Err(BackendError::invalid(message)),
            Err(VirusTotalKeyError::Storage(message)) => Err(BackendError::unavailable(format!(
                "couldn't remove the key: {message}"
            ))),
        }
    }

    fn has_api_key_settings(&self) -> bool {
        self.api_keys.read().is_some()
    }

    fn set_api_key(&self, key: Option<&str>) -> Result<String, BackendError> {
        let settings = self
            .api_keys
            .read()
            .clone()
            .ok_or_else(|| BackendError::unavailable("API key settings unavailable"))?;
        match settings.set(key) {
            Ok(message) => Ok(message),
            Err(ApiKeyError::Invalid(message)) => Err(BackendError::invalid(message)),
            Err(ApiKeyError::Storage(message)) => {
                Err(BackendError::unavailable(format!("couldn't save the key: {message}")))
            }
        }
    }

    fn clear_api_key(&self) -> Result<String, BackendError> {
        let settings = self
            .api_keys
            .read()
            .clone()
            .ok_or_else(|| BackendError::unavailable("API key settings unavailable"))?;
        match settings.clear() {
            Ok(message) => Ok(message),
            Err(ApiKeyError::Invalid(message)) => Err(BackendError::invalid(message)),
            Err(ApiKeyError::Storage(message)) => {
                Err(BackendError::unavailable(format!("couldn't remove the key: {message}")))
            }
        }
    }

    fn api_key_list(&self) -> Result<ApiKeyList, BackendError> {
        let settings = self
            .api_keys
            .read()
            .clone()
            .ok_or_else(|| BackendError::unavailable("API key settings unavailable"))?;
        Ok(settings.list())
    }

    fn create_api_key(&self, name: Option<&str>, key: Option<&str>) -> Result<String, BackendError> {
        let settings = self
            .api_keys
            .read()
            .clone()
            .ok_or_else(|| BackendError::unavailable("API key settings unavailable"))?;
        match settings.create(name, key) {
            Ok(message) => Ok(message),
            Err(ApiKeyError::Invalid(message)) => Err(BackendError::invalid(message)),
            Err(ApiKeyError::Storage(message)) => {
                Err(BackendError::unavailable(format!("couldn't save the key: {message}")))
            }
        }
    }

    fn revoke_api_key(&self, id_or_name: &str) -> Result<String, BackendError> {
        let settings = self
            .api_keys
            .read()
            .clone()
            .ok_or_else(|| BackendError::unavailable("API key settings unavailable"))?;
        match settings.revoke(id_or_name) {
            Ok(message) => Ok(message),
            Err(ApiKeyError::Invalid(message)) => Err(BackendError::invalid(message)),
            Err(ApiKeyError::Storage(message)) => {
                Err(BackendError::unavailable(format!("couldn't remove the key: {message}")))
            }
        }
    }

    fn port_owners(&self, port: Option<u16>) -> Result<Vec<onl_core::models::PortOwner>, BackendError> {
        let _ = port;
        Ok(Vec::new())
    }

    fn changes_refused(&self) -> Option<String> {
        self.changes_refused.read().clone()
    }

    fn save_problems(&self) -> Option<&SaveProblems> {
        Some(&self.save_problems)
    }

    fn history_retention(&self) -> HistoryRetentionStatus {
        let kept = *self.history.read();
        HistoryRetentionStatus {
            hourly_days: kept.hourly_days,
            daily_days: kept.daily_days,
            next_cleanup_at: None,
            last_cleanup_at: None,
            previous: None,
        }
    }

    fn change_history_retention(
        &self,
        change: HistoryRetentionChange,
    ) -> Result<HistoryRetentionStatus, BackendError> {
        if let Some(refused) = self.changes_refused.read().clone() {
            return Err(BackendError::unavailable(refused));
        }
        let mut kept = self.history.write();
        let before = *kept;
        let next = change.apply_to(before);
        if let Some(problem) = next.problem() {
            return Err(BackendError::invalid(problem));
        }
        *kept = next;
        Ok(HistoryRetentionStatus {
            hourly_days: next.hourly_days,
            daily_days: next.daily_days,
            next_cleanup_at: None,
            last_cleanup_at: None,
            previous: Some(before),
        })
    }

    fn backup(&self) -> Result<serde_json::Value, BackendError> {
        if let Some(refused) = self.changes_refused.read().clone() {
            return Err(BackendError::unavailable(refused));
        }
        Ok(self.current_backup().to_json())
    }

    fn restore(&self, json: &str, preview: bool) -> Result<RestoreResult, BackendError> {
        let backup = SetupBackup::parse(json).map_err(BackendError::invalid)?;
        if let Some(refused) = self.changes_refused.read().clone() {
            return Err(BackendError::unavailable(refused));
        }
        if backup.rules.is_none()
            && backup.ask_mode.as_ref().is_some_and(|ask| ask.enabled)
            && !self.engine_control.load(Ordering::SeqCst)
        {
            return Err(BackendError::unavailable("engine control unavailable"));
        }
        let current = self.current_backup();
        let before = current.counts_over(&current);
        if let Some(rules) = &backup.rules {
            if preview {
                if let Ok(text) = serde_json::to_string(rules) {
                    self.validate_rules_import(&text)?;
                }
            }
        }
        let after = backup.counts_over(&current);
        let result = RestoreResult { preview, before, after };
        if preview {
            return Ok(result);
        }
        if let Some(rules) = &backup.rules {
            let text = serde_json::to_string(rules).map_err(|e| BackendError::internal(e.to_string()))?;
            self.import_rules(&text, true)?;
        }
        if let Some(alerts) = backup.alerts {
            *self.alert_rules.write() = alerts;
        }
        if let Some(profiles) = backup.profiles {
            let parsed =
                ProfilesState::try_parse_json(&profiles.to_string()).map_err(BackendError::invalid)?;
            let automatic = parsed.is_automatic();
            *self.profiles.write() = parsed;
            *self.profile_choice.write() = ProfileChoice::new(if automatic {
                ProfileChooser::Nothing
            } else {
                ProfileChooser::Hand
            });
        }
        if let Some(limit) = backup.pc_limit {
            self.set_pc_limit(limit)?;
        }
        if let Some(auto_pause) = backup.auto_pause {
            let parsed = AutoPauseConfig::parse_json(&auto_pause.to_string())
                .map_err(BackendError::invalid)?;
            *self.auto_pause.write() = parsed;
        }
        if let Some(ask) = backup.ask_mode {
            self.ask_status.write().enabled = ask.enabled;
            self.ask_when_metered.store(ask.ask_when_metered, Ordering::SeqCst);
        }
        if let Some(metered) = backup.metered_networks {
            let parsed = MeteredNetworks::parse(&metered.to_string())
                .map_err(BackendError::invalid)?;
            *self.metered_networks.write() = parsed;
        }
        Ok(result)
    }
}
