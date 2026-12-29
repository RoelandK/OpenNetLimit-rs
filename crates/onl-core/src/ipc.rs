//! Named-pipe IPC protocol constants, shared with the CLI and the UI.

pub const PIPE_NAME: &str = "OpenNetLimit";
pub const PROTOCOL_VERSION: i32 = 1;
pub const RULE_NOT_FOUND: &str = "rule not found";
pub const ALERT_RULE_NOT_FOUND: &str = "alert rule not found";
pub const CONNECTION_NOT_OPEN: &str = "that connection isn't open any more";

pub const READ_COMMANDS: &[&str] = &[
    "SNAPSHOT",
    "RULES",
    "PROCESSES",
    "STATUS",
    "CONNECTION_LOG",
    "EXPORT_RULES",
    "STATS_HOURLY",
    "STATS_DAILY",
    "STATS_TOP",
    "QUOTAS",
    "ALERT_RULES",
    "ALERT_EVENTS",
    "PLUGINS",
    "GROUPS",
    "GROUP_RULES",
    "PC_LIMIT",
    "CONNECTIONS",
    "ASK",
    "AUTO_PAUSE",
    "PROFILES",
    "EXPLAIN_RULES",
    "HISTORY",
    "PC_LIMIT_SUGGESTION",
    "METERED_NETWORKS",
    "BACKUP",
    "API_KEYS",
    "PORTS",
    "CONNECTION_HISTORY",
    "HOSTS",
    "QUALITY",
    "LATENCY_HISTORY",
    "RUN_SPEED_TEST",
    "NEW_APP_ALERTS",
    "IP_NAMES",
    "URL_LOG",
];

pub const WRITE_COMMANDS: &[&str] = &[
    "ADD_RULE",
    "REMOVE_RULE",
    "UPDATE_RULE",
    "IMPORT_RULES",
    "VERIFY_PROCESS",
    "GEOIP",
    "ADD_ALERT_RULE",
    "UPDATE_ALERT_RULE",
    "REMOVE_ALERT_RULE",
    "RELOAD_PLUGINS",
    "PAUSE",
    "RESUME",
    "SET_PC_LIMIT",
    "CHANGE_PC_LIMIT",
    "SET_ASK_MODE",
    "ASK_ANSWER",
    // The REST API key lets a caller make every change above, so only administrators set it.
    "SET_API_KEY",
    "CLEAR_API_KEY",
    "CREATE_API_KEY",
    "REVOKE_API_KEY",
    "SET_HISTORY",
    "SET_QUALITY",
    "SET_NEW_APP_ALERTS",
    "SET_IP_NAME",
    "SET_URL_LOGGING",
    "CLEAR_URL_LOG",
    "RESTORE",
    "PREVIEW_RESTORE",
    "CLOSE_CONNECTION",
    "SET_AUTO_PAUSE",
    "ADD_PROFILE",
    "USE_PROFILE",
    "DELETE_PROFILE",
    "SET_PROFILE_TRIGGERS",
    "SET_METERED_NETWORKS",
    "SET_PROFILE_PC_LIMIT",
    "SET_VIRUSTOTAL_KEY",
    "CLEAR_VIRUSTOTAL_KEY",
];

pub fn is_valid_command(command: &str) -> bool {
    READ_COMMANDS.iter().any(|c| c.eq_ignore_ascii_case(command))
        || WRITE_COMMANDS.iter().any(|c| c.eq_ignore_ascii_case(command))
}

pub fn requires_admin(command: &str) -> bool {
    command.eq_ignore_ascii_case("API_KEYS")
        || WRITE_COMMANDS.iter().any(|c| c.eq_ignore_ascii_case(command))
}

/// What a [`ServiceProblem`] is about. A later service can have more of them.
pub mod service_problem_kinds {
    /// A change is in force, but its file couldn't be written, so a restart loses it.
    pub const CHANGE: &str = "change";
    /// How much of the data caps is used couldn't be written.
    pub const QUOTA_USE: &str = "quotaUse";
    /// What apps used couldn't be written to the traffic history.
    pub const HISTORY: &str = "history";
    /// Traffic the PC routes for others can't be read, so the whole-PC limit leaves it out.
    pub const ROUTED_TRAFFIC: &str = "routedTraffic";
}

/// Something that went wrong beside what the service was asked: a change that's in force but
/// couldn't be saved, or work it does on its own that failed. Mirrors `Core/IPC/ServiceProblem.cs`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ServiceProblem {
    /// One of [`service_problem_kinds`].
    pub kind: String,
    /// The file that couldn't be written, with its folder. Null when it isn't about a file.
    pub file: Option<String>,
    /// Why, in the words Windows or the service gave.
    pub reason: String,
    /// The whole of it as a sentence, for `onl` and scripts.
    pub message: String,
}

impl ServiceProblem {
    /// The field the reply to a change has when the change couldn't be saved.
    pub const NOT_SAVED_FIELD: &'static str = "notSaved";

    pub fn of(kind: &str, file: Option<&str>, reason: &str) -> Self {
        let file_text = file.unwrap_or("");
        let message = match kind {
            service_problem_kinds::QUOTA_USE => format!(
                "How much of each data cap is used couldn't be saved to {file_text}, so a restart would bring back an older count: {reason}"
            ),
            service_problem_kinds::HISTORY => format!(
                "What apps used couldn't be written to {file_text}, so the history leaves it out: {reason}"
            ),
            service_problem_kinds::ROUTED_TRAFFIC => format!(
                "Traffic this PC passes on for other devices doesn't count toward the whole-PC limit, because it couldn't be watched: {reason}"
            ),
            _ => format!(
                "What you changed is in force but couldn't be saved to {file_text}, so a restart will lose it: {reason}"
            ),
        };
        Self {
            kind: kind.to_string(),
            file: file.map(str::to_string),
            reason: reason.to_string(),
            message,
        }
    }

    /// Why the change a reply answers couldn't be saved, or `None` when it was.
    pub fn not_saved_in(reply: Option<&str>) -> Option<ServiceProblem> {
        let reply = reply?;
        let value: serde_json::Value = serde_json::from_str(reply).ok()?;
        let problem = value.as_object()?.get(Self::NOT_SAVED_FIELD)?;
        if !problem.is_object() {
            return None;
        }
        serde_json::from_value::<ServiceProblem>(problem.clone()).ok()
    }

    /// The reply with nothing in it but what the service sends when the change was saved.
    pub fn without_not_saved(reply: &str) -> String {
        if Self::not_saved_in(Some(reply)).is_none() {
            return reply.to_string();
        }
        let Ok(serde_json::Value::Object(mut body)) = serde_json::from_str::<serde_json::Value>(reply) else {
            return reply.to_string();
        };
        body.remove(Self::NOT_SAVED_FIELD);
        serde_json::to_string(&serde_json::Value::Object(body)).unwrap_or_else(|_| reply.to_string())
    }
}

/// Service diagnostics reported over the pipe and REST API.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DiagnosticInfo {
    pub protocol_version: i32,
    pub running: bool,
    pub engine_error: Option<String>,
    pub paused: bool,
    pub stay_paused: bool,
    /// Name of the watchlisted process that triggered an automatic pause, or None.
    pub auto_paused_by_process: Option<String>,
    pub driver_loaded_reason: Option<String>,
    /// WinDivert driver file signature state: `ok`, `expiringSoon`, `expired`, `untrusted`,
    /// `missing` or `unsignedOrUnreadable`. None from a service or check that didn't run.
    pub driver_signature_status: Option<String>,
    /// Authenticode signer of the WinDivert driver file, when it could be read.
    pub driver_signature_signer: Option<String>,
    /// UTC end date of the driver signing certificate, when it could be read.
    pub driver_signature_expires_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Whole days until the driver signing certificate expires (negative once expired).
    pub driver_signature_days_left: Option<i64>,
    /// Whether Windows trusts the driver file's Authenticode signature (WinVerifyTrust).
    pub driver_signature_trusted: Option<bool>,
    /// Warning when the driver signature is expired, close to expiring or untrusted.
    pub driver_signature_warning: Option<String>,
    pub changes_refused: Option<String>,
    /// The newest thing that went wrong beside the engine, such as a change that couldn't be saved.
    pub problem: Option<ServiceProblem>,
    pub active_flows: i32,
    pub active_rules: i32,
    /// Name of the active rule profile (e.g. "Default", "Gaming", "Work").
    pub active_profile: String,
    /// What chose the active profile. None from a service too old to say.
    pub profile_choice: Option<crate::models::ProfileChoice>,
    pub network: Option<crate::models::NetworkState>,
    pub packets_delayed: i64,
    pub packets_dropped: i64,
    pub packets_sent: i64,
    pub packets_blocked: i64,
    pub started_at: chrono::DateTime<chrono::Utc>,
    /// Whether VirusTotal lookups have a key and are turned on.
    pub virus_total_configured: bool,
    /// Whether the VirusTotal key in use was saved with `onl virustotal-key set`.
    pub virus_total_key_saved: bool,
    /// Whether the service's environment holds a VirusTotal key, in use or not.
    pub virus_total_key_in_environment: bool,
    /// Days the history keeps an app's daily totals, or 0 when they're kept for good.
    pub stats_retention_days: i32,
    /// Days the history keeps an app's traffic hour by hour.
    pub stats_hourly_retention_days: i32,
    /// Recent times a limit didn't hold: an app moved data well past it for 10 seconds or more.
    pub limit_overruns: Vec<crate::models::LimitOverrun>,
    /// What the whole-PC limit is at while it follows the line. Null when it doesn't, and
    /// nothing is pinged.
    pub following_line: Option<crate::models::LineFollowing>,
}

impl Default for DiagnosticInfo {
    fn default() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            running: false,
            engine_error: None,
            paused: false,
            stay_paused: false,
            auto_paused_by_process: None,
            driver_loaded_reason: None,
            driver_signature_status: None,
            driver_signature_signer: None,
            driver_signature_expires_at: None,
            driver_signature_days_left: None,
            driver_signature_trusted: None,
            driver_signature_warning: None,
            changes_refused: None,
            problem: None,
            active_flows: 0,
            active_rules: 0,
            active_profile: crate::models::ProfilesState::DEFAULT_PROFILE_NAME.to_string(),
            profile_choice: None,
            network: None,
            packets_delayed: 0,
            packets_dropped: 0,
            packets_sent: 0,
            packets_blocked: 0,
            started_at: chrono::DateTime::default(),
            virus_total_configured: false,
            virus_total_key_saved: false,
            virus_total_key_in_environment: false,
            stats_retention_days: crate::models::HistoryRetention::DEFAULT.daily_days,
            stats_hourly_retention_days: crate::models::HistoryRetention::DEFAULT.hourly_days,
            limit_overruns: Vec::new(),
            following_line: None,
        }
    }
}

impl DiagnosticInfo {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_match_original_sets() {
        assert!(is_valid_command("snapshot"));
        assert!(is_valid_command("SET_PC_LIMIT"));
        assert!(!is_valid_command("NOPE"));
        assert!(!requires_admin("rules"));
        assert!(requires_admin("add_rule"));
        assert!(requires_admin("SET_API_KEY"));
    }
}
