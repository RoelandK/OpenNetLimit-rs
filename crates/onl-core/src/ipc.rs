//! Named-pipe IPC protocol constants, shared with the CLI and the UI.

pub const PIPE_NAME: &str = "OpenNetLimit";
pub const PROTOCOL_VERSION: i32 = 1;
pub const RULE_NOT_FOUND: &str = "rule not found";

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
];

pub fn is_valid_command(command: &str) -> bool {
    READ_COMMANDS.iter().any(|c| c.eq_ignore_ascii_case(command))
        || WRITE_COMMANDS.iter().any(|c| c.eq_ignore_ascii_case(command))
}

pub fn requires_admin(command: &str) -> bool {
    WRITE_COMMANDS.iter().any(|c| c.eq_ignore_ascii_case(command))
}

/// Service diagnostics reported over the pipe and REST API.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DiagnosticInfo {
    pub protocol_version: i32,
    pub running: bool,
    pub engine_error: Option<String>,
    pub paused: bool,
    pub stay_paused: bool,
    pub driver_loaded_reason: Option<String>,
    pub changes_refused: Option<String>,
    pub active_flows: i32,
    pub active_rules: i32,
    pub network: Option<crate::models::NetworkState>,
    pub packets_delayed: i64,
    pub packets_dropped: i64,
    pub packets_sent: i64,
    pub packets_blocked: i64,
    pub started_at: chrono::DateTime<chrono::Utc>,
}

impl DiagnosticInfo {
    pub fn new() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            ..Default::default()
        }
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
