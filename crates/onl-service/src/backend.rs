//! The service backend boundary: everything stateful the pipe server and REST router need is
//! reached through [`ServiceBackend`]. The engine host (next wave: `EngineWorker`/`Program`)
//! implements it on top of `RuleEngine`, `TrafficMonitor`, `ControlPlaneState`, storage and
//! the lookup services. [`InMemoryBackend`] is the simple test/demo implementation.

use crate::api::{ApiKeyError, ApiKeySettings};
use crate::control::SaveProblems;
use crate::plugins::PluginManager;
use crate::storage::{ProcessTotalEntry, SetupBackup, TrafficStatEntry, TrafficStatsDb};
use crate::util::enrich_json_message;
use onl_core::ipc::{
    is_valid_command, requires_admin, DiagnosticInfo, CONNECTION_NOT_OPEN, RULE_NOT_FOUND,
};
use onl_core::normalize_process_name;
use onl_core::models::{
    AskAnswer, AskChoice, AskStatus, BandwidthAlertEvent, BandwidthAlertRule, BandwidthRule,
    GeoIpInfo, GeoIpStatus, HistoryRetention, HistoryRetentionChange, HistoryRetentionStatus,
    NetworkState, OpenConnection, PluginManifest, ProcessTrafficInfo, ProcessVerificationInfo,
    ProcessVerificationStatus, RestoreResult, TrafficSnapshot, WholePcLimit, WholePcLimitChange,
};
use onl_engine::monitoring::ConnectionLogEntry;
use onl_engine::rules::QuotaState;
use parking_lot::RwLock;
use serde::Serialize;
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
            "AUTO_PAUSE" | "METERED_NETWORKS" | "PROFILES" | "SET_AUTO_PAUSE"
            | "SET_METERED_NETWORKS" | "ADD_PROFILE" | "USE_PROFILE" | "DELETE_PROFILE"
            | "SET_PROFILE_TRIGGERS" | "SET_PROFILE_PC_LIMIT" => {
                Err(BackendError::unavailable("engine control unavailable"))
            }
            "PC_LIMIT_SUGGESTION" => Err(BackendError::unavailable("stats unavailable")),
            "SET_VIRUSTOTAL_KEY" | "CLEAR_VIRUSTOTAL_KEY" => {
                Err(BackendError::unavailable("VirusTotal key settings unavailable"))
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
    profiles: RwLock<serde_json::Value>,
    auto_pause: RwLock<serde_json::Value>,
    metered_networks: RwLock<serde_json::Value>,
    ask_when_metered: AtomicBool,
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
            profiles: RwLock::new(crate::storage::setup_backup::default_profiles()),
            auto_pause: RwLock::new(crate::storage::setup_backup::default_auto_pause()),
            metered_networks: RwLock::new(crate::storage::setup_backup::default_metered_networks()),
            ask_when_metered: AtomicBool::new(false),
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
            profiles: Some(self.profiles.read().clone()),
            pc_limit: Some(*self.pc_limit.read()),
            auto_pause: Some(self.auto_pause.read().clone()),
            ask_mode: Some(crate::storage::state_file_store::AskModeFile {
                enabled: self.ask_status.read().enabled,
                ask_when_metered: self.ask_when_metered.load(Ordering::SeqCst),
            }),
            metered_networks: Some(self.metered_networks.read().clone()),
        }
    }

    pub fn set_history_retention_value(&self, retention: HistoryRetention) {
        *self.history.write() = retention;
    }
}

impl ServiceBackend for InMemoryBackend {
    fn diagnostics(&self) -> DiagnosticInfo {
        let mut diag = self.diagnostics.read().clone();
        diag.active_rules = self.rules.read().len() as i32;
        diag.changes_refused = self.changes_refused.read().clone();
        if diag.problem.is_none() {
            diag.problem = self.save_problems.newest();
        }
        let kept = *self.history.read();
        diag.stats_retention_days = kept.daily_days;
        diag.stats_hourly_retention_days = kept.hourly_days;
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
            *self.profiles.write() = profiles;
        }
        if let Some(limit) = backup.pc_limit {
            self.set_pc_limit(limit)?;
        }
        if let Some(auto_pause) = backup.auto_pause {
            *self.auto_pause.write() = auto_pause;
        }
        if let Some(ask) = backup.ask_mode {
            self.ask_status.write().enabled = ask.enabled;
            self.ask_when_metered.store(ask.ask_when_metered, Ordering::SeqCst);
        }
        if let Some(metered) = backup.metered_networks {
            *self.metered_networks.write() = metered;
        }
        Ok(result)
    }
}
