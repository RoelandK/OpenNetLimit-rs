//! The whole setup in one file, mirroring `Storage/SetupBackup.cs`. Keys, webhook addresses and
//! history have no place in it, so a backup can be kept or passed on without giving those away.
//! A section a file leaves out stays as it is when the file is restored.

use super::state_file_store::AskModeFile;
use onl_core::models::{
    BandwidthAlertRule, BandwidthRule, SetupCounts, WholePcLimit,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::HashSet;

pub const CURRENT_VERSION: i32 = 1;
pub const SECTIONS: [&str; 7] = [
    "rules",
    "alerts",
    "profiles",
    "pcLimit",
    "autoPause",
    "askMode",
    "meteredNetworks",
];
const DEFAULT_PROFILE_NAME: &str = "Default";
const MAX_PROFILES: usize = 32;
const MAX_PROFILE_NAME_LENGTH: usize = 64;
const MAX_NAMES: usize = 128;
const MAX_PROCESS_NAME_LENGTH: usize = 128;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetupBackup {
    pub version: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rules: Option<Vec<BandwidthRule>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alerts: Option<Vec<BandwidthAlertRule>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profiles: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pc_limit: Option<WholePcLimit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_pause: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ask_mode: Option<AskModeFile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metered_networks: Option<Value>,
}

impl Default for SetupBackup {
    fn default() -> Self {
        Self {
            version: CURRENT_VERSION,
            rules: None,
            alerts: None,
            profiles: None,
            pc_limit: None,
            auto_pause: None,
            ask_mode: None,
            metered_networks: None,
        }
    }
}

impl SetupBackup {
    pub fn to_json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    /// What there is once this is restored over `current`, which has every section.
    pub fn counts_over(&self, current: &SetupBackup) -> SetupCounts {
        let rules = self
            .rules
            .as_ref()
            .or(current.rules.as_ref())
            .map(Vec::len)
            .unwrap_or(0);
        let alerts = self
            .alerts
            .as_ref()
            .or(current.alerts.as_ref())
            .map(Vec::len)
            .unwrap_or(0);
        let profiles_value = self
            .profiles
            .as_ref()
            .or(current.profiles.as_ref());
        let profiles = profiles_value.map(profile_count).unwrap_or(1);
        let pc_limit = self
            .pc_limit
            .or(current.pc_limit)
            .map(|limit| !limit.is_off())
            .unwrap_or(false);
        let auto_pause = self
            .auto_pause
            .as_ref()
            .or(current.auto_pause.as_ref())
            .map(auto_pause_count)
            .unwrap_or(0);
        let ask_mode = self
            .ask_mode
            .as_ref()
            .or(current.ask_mode.as_ref())
            .map(|ask| ask.enabled)
            .unwrap_or(false);
        let metered = self
            .metered_networks
            .as_ref()
            .or(current.metered_networks.as_ref())
            .map(metered_count)
            .unwrap_or(0);
        SetupCounts {
            rules: rules as i32,
            alerts: alerts as i32,
            profiles: profiles as i32,
            pc_limit,
            auto_pause_programs: auto_pause as i32,
            ask_mode,
            metered_networks: metered as i32,
        }
    }

    /// Reads a backup and checks everything in it but the rules' engine-level validation, which
    /// the caller runs against the rule engine.
    pub fn parse(json: &str) -> Result<SetupBackup, String> {
        let root: Value = match serde_json::from_str(json) {
            Ok(value) => value,
            Err(e) => return Err(format!("invalid JSON: {e}")),
        };
        if root.is_array() {
            return Err(
                "This file holds rules and nothing else. Use Import on the Rules tab or `onl rules import` for it."
                    .to_string(),
            );
        }
        let Value::Object(file) = root else {
            return Err("This isn't a backup of the setup. A backup says its version.".to_string());
        };
        let version = file
            .get("version")
            .and_then(Value::as_i64)
            .filter(|v| *v >= 1);
        let Some(version) = version else {
            return Err("This isn't a backup of the setup. A backup says its version.".to_string());
        };
        if version > CURRENT_VERSION as i64 {
            return Err(
                "This backup comes from a newer version of OpenNetLimit-RS. Update this one first."
                    .to_string(),
            );
        }
        if let Some(unknown) = file
            .keys()
            .find(|name| name.as_str() != "version" && !SECTIONS.contains(&name.as_str()))
        {
            return Err(format!(
                "A backup has no section \"{unknown}\". It can have {}.",
                SECTIONS.join(", ")
            ));
        }
        let has_any = SECTIONS
            .iter()
            .any(|section| file.get(*section).is_some_and(|v| !v.is_null()));
        if !has_any {
            return Err("There's nothing in this backup to restore.".to_string());
        }

        let mut backup = SetupBackup::default();
        if let Some(section) = section_of(&file, "rules") {
            backup.rules = Some(
                section_checked("rules", || parse_rules(section))
                    .map_err(|msg| format!("Nothing was restored, because rules in the backup can't be used: {msg}"))?,
            );
        }
        if let Some(section) = section_of(&file, "alerts") {
            backup.alerts = Some(section_checked("alerts", || parse_alerts(section))?);
        }
        if let Some(section) = section_of(&file, "profiles") {
            backup.profiles = Some(section_checked("profiles", || parse_profiles(section))?);
        }
        if let Some(section) = section_of(&file, "pcLimit") {
            backup.pc_limit = Some(section_checked("pcLimit", || {
                WholePcLimit::parse(&section.to_string())
            })?);
        }
        if let Some(section) = section_of(&file, "autoPause") {
            backup.auto_pause = Some(section_checked("autoPause", || parse_auto_pause(section))?);
        }
        if let Some(section) = section_of(&file, "askMode") {
            backup.ask_mode = Some(section_checked("askMode", || parse_ask_mode(section))?);
        }
        if let Some(section) = section_of(&file, "meteredNetworks") {
            backup.metered_networks =
                Some(section_checked("meteredNetworks", || parse_metered_networks(section))?);
        }
        backup.version = version as i32;
        Ok(backup)
    }
}

fn section_of<'a>(file: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    file.get(name).filter(|value| !value.is_null())
}

fn section_checked<T>(name: &str, read: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    read().map_err(|message| {
        format!("Nothing was restored, because {name} in the backup can't be used: {message}")
    })
}

pub fn validate_rule_basic(rule: &BandwidthRule) -> Result<(), String> {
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
        return Err("A rule needs a ProcessName or ProcessPath (or a ServiceName).".to_string());
    }
    if rule.download_bytes_per_second < 0 || rule.upload_bytes_per_second < 0 {
        return Err("Download and upload rates cannot be negative.".to_string());
    }
    if let Some(filter) = &rule.remote_port_filter {
        if let Some(wrong) = filter.error() {
            return Err(format!("{wrong} Leave the filter out for any port."));
        }
    }
    if let Some(filter) = &rule.remote_address_filter {
        if !filter.trim().is_empty() && !BandwidthRule::is_valid_remote_address_filter(filter) {
            return Err(format!("remoteAddressFilter \"{filter}\" is not an IP address or CIDR range."));
        }
    }
    if let Some(filter) = &rule.protocol_filter {
        if !filter.trim().is_empty() && !BandwidthRule::is_valid_protocol_filter(filter) {
            return Err(format!("protocolFilter \"{filter}\" is not TCP or UDP."));
        }
    }
    if let Some(filter) = &rule.dns_domain_filter {
        if !filter.trim().is_empty() && !BandwidthRule::is_valid_domain_filter(filter) {
            return Err(format!("dnsDomainFilter \"{filter}\" is not a domain name."));
        }
    }
    if let Some(note) = &rule.note {
        if note.chars().count() > BandwidthRule::MAX_NOTE_LENGTH {
            return Err(format!(
                "A rule's note can have at most {} characters.",
                BandwidthRule::MAX_NOTE_LENGTH
            ));
        }
    }
    Ok(())
}

fn parse_rules(section: &Value) -> Result<Vec<BandwidthRule>, String> {
    let Value::Array(items) = section else {
        return Err("it isn't a list".to_string());
    };
    let mut rules = Vec::new();
    for item in items {
        if item.is_null() {
            return Err("a rule in the list is empty".to_string());
        }
        let rule: BandwidthRule = serde_json::from_value(item.clone()).map_err(|e| {
            format!("invalid JSON: {}", crate::util::enrich_json_message(&e.to_string()))
        })?;
        validate_rule_basic(&rule)?;
        rules.push(rule);
    }
    Ok(rules)
}

fn parse_alerts(section: &Value) -> Result<Vec<BandwidthAlertRule>, String> {
    let Value::Array(items) = section else {
        return Err("it isn't a list".to_string());
    };
    let mut alerts = Vec::new();
    for item in items {
        if item.is_null() {
            return Err("an alert in the list is empty".to_string());
        }
        let alert: BandwidthAlertRule = serde_json::from_value(item.clone()).map_err(|e| {
            format!("invalid JSON: {}", crate::util::enrich_json_message(&e.to_string()))
        })?;
        if alert.threshold_bytes_per_second <= 0 {
            return Err("An alert needs a thresholdBytesPerSecond above 0.".to_string());
        }
        if alert.cooldown_seconds < 0 {
            return Err("cooldownSeconds can't be negative.".to_string());
        }
        alerts.push(alert);
    }
    Ok(alerts)
}

fn profile_count(value: &Value) -> usize {
    value
        .get("profiles")
        .and_then(Value::as_array)
        .map(|p| p.len())
        .unwrap_or(1)
}

fn auto_pause_count(value: &Value) -> usize {
    value
        .get("processes")
        .and_then(Value::as_array)
        .map(|p| p.len())
        .unwrap_or(0)
}

fn metered_count(value: &Value) -> usize {
    value
        .get("names")
        .and_then(Value::as_array)
        .map(|p| p.len())
        .unwrap_or(0)
}

fn normalize_profile_name(raw: &str) -> Result<String, String> {
    if raw.trim().is_empty() {
        return Err("Profile name cannot be empty.".to_string());
    }
    let trimmed = raw.trim();
    if trimmed == "." || trimmed == ".." {
        return Err("Profile name cannot be \".\" or \"..\".".to_string());
    }
    if trimmed.chars().count() > MAX_PROFILE_NAME_LENGTH {
        return Err(format!(
            "Profile name cannot exceed {MAX_PROFILE_NAME_LENGTH} characters."
        ));
    }
    if trimmed.chars().any(|c| c.is_control() || c == '/' || c == '\\') {
        return Err("Profile name contains characters that can't be used.".to_string());
    }
    Ok(trimmed.to_string())
}

fn normalize_single_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let trimmed = if trimmed.to_ascii_lowercase().ends_with(".exe") {
        trimmed[..trimmed.len() - 4].trim()
    } else {
        trimmed
    };
    if trimmed.is_empty() || trimmed.chars().count() > MAX_PROCESS_NAME_LENGTH {
        return None;
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || matches!(c, '*' | '?' | '/' | '\\' | ':'))
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn normalize_program_names(names: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut result = Vec::new();
    for raw in names {
        let Some(name) = normalize_single_name(raw) else { continue };
        if seen.insert(name.to_ascii_lowercase()) {
            result.push(name);
            if result.len() >= MAX_NAMES {
                break;
            }
        }
    }
    result
}

fn normalize_network_names(names: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut result = Vec::new();
    for raw in names {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(trimmed.to_ascii_lowercase()) {
            result.push(trimmed.to_string());
            if result.len() >= MAX_NAMES {
                break;
            }
        }
    }
    result
}

fn get_ci<'a>(map: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    map.iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

fn parse_profiles(section: &Value) -> Result<Value, String> {
    let Value::Object(object) = section else {
        return Err("invalid JSON: expected a JSON object".to_string());
    };
    // Unknown fields: System.Text.Json ignores them by default.
    let mut names: HashSet<String> = HashSet::new();
    names.insert(DEFAULT_PROFILE_NAME.to_ascii_lowercase());
    let mut profiles: Vec<String> = Vec::new();
    let raw_profiles = get_ci(object, "profiles");
    if let Some(raw) = raw_profiles {
        let Value::Array(items) = raw else {
            return Err("invalid JSON: profiles must be a list of names".to_string());
        };
        for item in items {
            let Some(raw_name) = item.as_str() else {
                return Err("invalid JSON: profile names must be strings".to_string());
            };
            let name = normalize_profile_name(raw_name)?;
            if names.insert(name.to_ascii_lowercase()) {
                profiles.push(name);
            }
        }
    }
    if profiles.is_empty() && raw_profiles.is_none() {
        profiles.push(DEFAULT_PROFILE_NAME.to_string());
    } else {
        // Keep Default listed if the file left it out; it always exists.
        if !names.contains(&DEFAULT_PROFILE_NAME.to_ascii_lowercase()) {
            names.insert(DEFAULT_PROFILE_NAME.to_ascii_lowercase());
        }
        if !profiles.iter().any(|p| p.eq_ignore_ascii_case(DEFAULT_PROFILE_NAME)) {
            profiles.insert(0, DEFAULT_PROFILE_NAME.to_string());
        }
    }
    if names.len() > MAX_PROFILES {
        return Err(format!("there can't be more than {MAX_PROFILES}"));
    }
    let active = match get_ci(object, "activeProfile") {
        None | Some(Value::Null) => DEFAULT_PROFILE_NAME.to_string(),
        Some(Value::String(name)) => {
            if !names.contains(&name.to_ascii_lowercase()) {
                return Err(format!("there's no profile \"{name}\" in the list"));
            }
            profiles
                .iter()
                .find(|p| p.eq_ignore_ascii_case(name))
                .cloned()
                .unwrap_or_else(|| name.clone())
        }
        Some(_) => return Err("invalid JSON: activeProfile must be a string".to_string()),
    };
    // The default profile's canonical spelling.
    if profiles
        .iter()
        .any(|p| p.eq_ignore_ascii_case(DEFAULT_PROFILE_NAME) && p != DEFAULT_PROFILE_NAME)
    {
        for p in profiles.iter_mut() {
            if p.eq_ignore_ascii_case(DEFAULT_PROFILE_NAME) {
                *p = DEFAULT_PROFILE_NAME.to_string();
            }
        }
    }
    let automatic = match get_ci(object, "automatic") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(value)) => Some(*value),
        Some(_) => return Err("invalid JSON: automatic must be true or false".to_string()),
    };
    let mut triggers_out = Map::new();
    if let Some(raw) = get_ci(object, "triggers").filter(|v| !v.is_null()) {
        let Value::Object(triggers) = raw else {
            return Err("invalid JSON: triggers must be an object".to_string());
        };
        for (key, value) in triggers {
            if !names.contains(&key.to_ascii_lowercase()) {
                return Err(format!("there's no profile \"{key}\" in the list"));
            }
            let canonical = profiles
                .iter()
                .find(|p| p.eq_ignore_ascii_case(key))
                .cloned()
                .unwrap_or_else(|| key.clone());
            let Value::Object(trigger_obj) = value else {
                return Err("invalid JSON: triggers must hold objects".to_string());
            };
            let mut programs = Vec::new();
            let mut networks = Vec::new();
            for (field, target) in [("programs", &mut programs), ("networks", &mut networks)] {
                if let Some(raw_list) = get_ci(trigger_obj, field).filter(|v| !v.is_null()) {
                    let Value::Array(items) = raw_list else {
                        return Err(format!("invalid JSON: {field} must be a list of names"));
                    };
                    for item in items {
                        let Some(name) = item.as_str() else {
                            return Err(format!("invalid JSON: {field} must be a list of names"));
                        };
                        target.push(name.to_string());
                    }
                }
            }
            if programs.len() > MAX_NAMES || networks.len() > MAX_NAMES {
                return Err(format!(
                    "a profile can list up to {MAX_NAMES} programs and {MAX_NAMES} networks"
                ));
            }
            let invalid: Vec<String> = programs
                .iter()
                .filter(|name| !name.trim().is_empty() && normalize_single_name(name).is_none())
                .map(|name| name.trim().to_string())
                .collect();
            if !invalid.is_empty() {
                return Err(format!("not a program's name: {}", invalid.join(", ")));
            }
            let mut out = Map::new();
            out.insert(
                "programs".to_string(),
                Value::Array(
                    normalize_program_names(&programs)
                        .into_iter()
                        .map(Value::String)
                        .collect(),
                ),
            );
            out.insert(
                "networks".to_string(),
                Value::Array(
                    normalize_network_names(&networks)
                        .into_iter()
                        .map(Value::String)
                        .collect(),
                ),
            );
            triggers_out.insert(canonical, Value::Object(out));
        }
    }
    let mut pc_limits_out = Map::new();
    if let Some(raw) = get_ci(object, "pcLimits").filter(|v| !v.is_null()) {
        let Value::Object(limits) = raw else {
            return Err("invalid JSON: pcLimits must be an object".to_string());
        };
        for (key, value) in limits {
            if !names.contains(&key.to_ascii_lowercase()) {
                return Err(format!("there's no profile \"{key}\" in the list"));
            }
            let canonical = profiles
                .iter()
                .find(|p| p.eq_ignore_ascii_case(key))
                .cloned()
                .unwrap_or_else(|| key.clone());
            if value.is_null() {
                continue;
            }
            let limit = WholePcLimit::parse(&value.to_string())?;
            if let Some(problem) = limit.problem() {
                return Err(problem.to_string());
            }
            pc_limits_out.insert(canonical, serde_json::to_value(limit).unwrap_or(Value::Null));
        }
    }
    let mut out = Map::new();
    out.insert("activeProfile".to_string(), Value::String(active));
    out.insert(
        "profiles".to_string(),
        Value::Array(profiles.into_iter().map(Value::String).collect()),
    );
    if let Some(automatic) = automatic {
        out.insert("automatic".to_string(), Value::Bool(automatic));
    }
    out.insert("triggers".to_string(), Value::Object(triggers_out));
    out.insert("pcLimits".to_string(), Value::Object(pc_limits_out));
    Ok(Value::Object(out))
}

fn parse_auto_pause(section: &Value) -> Result<Value, String> {
    let Value::Object(object) = section else {
        return Err("auto-pause configuration must be a JSON object".to_string());
    };
    if object.keys().any(|k| k.eq_ignore_ascii_case("error")) {
        return Err("auto-pause payload is an error response".to_string());
    }
    let mut enabled = true;
    if let Some(raw) = get_ci(object, "enabled") {
        match raw {
            Value::Bool(value) => enabled = *value,
            _ => return Err("invalid JSON: enabled must be true or false".to_string()),
        }
    }
    let mut processes: Vec<String> = Vec::new();
    if let Some(raw) = get_ci(object, "processes") {
        let Value::Array(items) = raw else {
            return Err("invalid JSON: processes must be a list of names".to_string());
        };
        let mut invalid = Vec::new();
        for item in items {
            match item.as_str() {
                Some(name) => {
                    if !name.trim().is_empty() && normalize_single_name(name).is_none() {
                        invalid.push(name.trim().to_string());
                    } else {
                        processes.push(name.to_string());
                    }
                }
                None => return Err("invalid JSON: processes must be a list of names".to_string()),
            }
        }
        if !invalid.is_empty() {
            return Err(format!("not a process name: {}", invalid.join(", ")));
        }
    }
    let mut out = Map::new();
    out.insert("enabled".to_string(), Value::Bool(enabled));
    out.insert(
        "processes".to_string(),
        Value::Array(
            normalize_program_names(&processes)
                .into_iter()
                .map(Value::String)
                .collect(),
        ),
    );
    Ok(Value::Object(out))
}

fn parse_ask_mode(section: &Value) -> Result<AskModeFile, String> {
    let Value::Object(object) = section else {
        return Err("invalid JSON: expected a JSON object".to_string());
    };
    let read_bool = |name: &str| -> Result<Option<bool>, String> {
        match object
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
        {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Bool(value)) => Ok(Some(*value)),
            Some(_) => Err(format!("invalid JSON: {name} must be true or false")),
        }
    };
    Ok(AskModeFile {
        enabled: read_bool("enabled")?.unwrap_or(false),
        ask_when_metered: read_bool("askWhenMetered")?.unwrap_or(false),
    })
}

fn parse_metered_networks(section: &Value) -> Result<Value, String> {
    let Value::Object(object) = section else {
        return Err("invalid JSON: expected a JSON object".to_string());
    };
    let raw = get_ci(object, "names");
    let Some(Value::Array(items)) = raw else {
        if raw.is_none() || raw.is_some_and(Value::is_null) {
            return Err("send the networks' names: {\"names\": [\"My phone\"]}".to_string());
        }
        return Err("invalid JSON: names must be a list".to_string());
    };
    if items.len() > MAX_NAMES {
        return Err(format!("the list can hold up to {MAX_NAMES} networks"));
    }
    let mut names = Vec::new();
    for item in items {
        let Some(name) = item.as_str() else {
            return Err("invalid JSON: names must be strings".to_string());
        };
        names.push(name.to_string());
    }
    let mut out = Map::new();
    out.insert(
        "names".to_string(),
        Value::Array(
            normalize_network_names(&names)
                .into_iter()
                .map(Value::String)
                .collect(),
        ),
    );
    Ok(Value::Object(out))
}

/// Defaults for sections a fresh service has never written.
pub fn default_profiles() -> Value {
    let mut out = Map::new();
    out.insert(
        "activeProfile".to_string(),
        Value::String(DEFAULT_PROFILE_NAME.to_string()),
    );
    out.insert(
        "profiles".to_string(),
        Value::Array(vec![Value::String(DEFAULT_PROFILE_NAME.to_string())]),
    );
    out.insert("triggers".to_string(), Value::Object(Map::new()));
    out.insert("pcLimits".to_string(), Value::Object(Map::new()));
    Value::Object(out)
}

pub fn default_auto_pause() -> Value {
    let mut out = Map::new();
    out.insert("enabled".to_string(), Value::Bool(true));
    out.insert("processes".to_string(), Value::Array(Vec::new()));
    Value::Object(out)
}

pub fn default_metered_networks() -> Value {
    let mut out = Map::new();
    out.insert("names".to_string(), Value::Array(Vec::new()));
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_a_plain_rule_list_with_a_helpful_message() {
        let error = SetupBackup::parse("[]").unwrap_err();
        assert!(error.contains("holds rules and nothing else"), "{error}");
    }

    #[test]
    fn rejects_files_without_version_unknown_sections_and_empty_backups() {
        assert!(SetupBackup::parse("{}").unwrap_err().contains("says its version"));
        assert!(SetupBackup::parse(r#"{"version":"1"}"#).unwrap_err().contains("says its version"));
        assert!(SetupBackup::parse(r#"{"version":0,"rules":[]}"#).unwrap_err().contains("says its version"));
        assert!(SetupBackup::parse(r#"{"version":2,"rules":[]}"#).unwrap_err().contains("newer version"));
        assert!(SetupBackup::parse(r#"{"version":1,"keys":{}}"#).unwrap_err().contains("no section \"keys\""));
        assert!(SetupBackup::parse(r#"{"version":1}"#).unwrap_err().contains("nothing in this backup"));
    }

    #[test]
    fn parses_a_backup_with_all_sections_and_counts_it() {
        let json = r#"{
            "version": 1,
            "rules": [{"name":"steam","processName":"steam","downloadBytesPerSecond":1000}],
            "alerts": [{"name":"big","processName":"steam","thresholdBytesPerSecond":2048}],
            "profiles": {"activeProfile":"Default","profiles":["Default","Gaming"],"automatic":true,"triggers":{},"pcLimits":{}},
            "pcLimit": {"downloadBytesPerSecond": 100000, "uploadBytesPerSecond": 0, "includeLan": false},
            "autoPause": {"enabled": true, "processes": ["game"]},
            "askMode": {"enabled": true, "askWhenMetered": false},
            "meteredNetworks": {"names": ["My phone"]}
        }"#;
        let backup = SetupBackup::parse(json).unwrap();
        assert_eq!(backup.version, 1);
        assert_eq!(backup.rules.as_ref().unwrap().len(), 1);
        assert_eq!(backup.alerts.as_ref().unwrap().len(), 1);
        assert!(backup.ask_mode.as_ref().unwrap().enabled);
        let counts = backup.counts_over(&SetupBackup::default());
        assert_eq!(counts.rules, 1);
        assert_eq!(counts.alerts, 1);
        assert_eq!(counts.profiles, 2);
        assert!(counts.pc_limit);
        assert_eq!(counts.auto_pause_programs, 1);
        assert!(counts.ask_mode);
        assert_eq!(counts.metered_networks, 1);
        let value = backup.to_json();
        assert_eq!(value["version"], 1);
        assert!(value.get("pcLimit").is_some());
        assert!(value.get("meteredNetworks").is_some());
    }

    #[test]
    fn omitted_sections_leave_the_current_setup_as_it_is() {
        let current = SetupBackup {
            rules: Some(vec![BandwidthRule::default()]),
            alerts: Some(vec![]),
            profiles: Some(default_profiles()),
            pc_limit: Some(WholePcLimit::OFF),
            auto_pause: Some(default_auto_pause()),
            ask_mode: Some(AskModeFile { enabled: false, ask_when_metered: false }),
            metered_networks: Some(default_metered_networks()),
            ..Default::default()
        };
        let backup = SetupBackup::parse(r#"{"version":1,"askMode":{"enabled":true}}"#).unwrap();
        let counts = backup.counts_over(&current);
        assert_eq!(counts.rules, 1, "rules section left out stays");
        assert!(counts.ask_mode);
        assert!(backup.rules.is_none());
    }

    #[test]
    fn refuses_bad_sections_with_the_section_name() {
        let cases: &[(&str, &str)] = &[
            (r#"{"version":1,"rules":"nope"}"#, "rules in the backup can't be used"),
            (r#"{"version":1,"rules":[{}]}"#, "rules in the backup can't be used"),
            (r#"{"version":1,"alerts":[{"processName":"x","thresholdBytesPerSecond":0}]}"#, "thresholdBytesPerSecond"),
            (r#"{"version":1,"pcLimit":{"downloadBytesPerSecond":-1}}"#, "pcLimit in the backup"),
            (r#"{"version":1,"profiles":{"profiles":["Default"],"activeProfile":"Nope"}}"#, "no profile \"Nope\""),
            (r#"{"version":1,"profiles":{"profiles":["Default","a/b"]}}"#, "profiles in the backup"),
            (r#"{"version":1,"autoPause":{"processes":["bad*name"]}}"#, "not a process name"),
            (r#"{"version":1,"askMode":{"enabled":"yes"}}"#, "enabled must be true or false"),
            (r#"{"version":1,"meteredNetworks":{}}"#, "send the networks' names"),
        ];
        for (json, why) in cases {
            let error = SetupBackup::parse(json).unwrap_err();
            assert!(error.contains(why), "{json} -> {error} (expected {why})");
        }
    }

    #[test]
    fn profile_limits_and_triggers_are_validated() {
        let ok = r#"{"version":1,"profiles":{"profiles":["Default","Gaming"],"activeProfile":"gaming","triggers":{"Gaming":{"programs":["steam.exe"],"networks":["Home"]}},"pcLimits":{"Gaming":{"downloadBytesPerSecond":5000}}}}"#;
        let backup = SetupBackup::parse(ok).unwrap();
        let profiles = backup.profiles.unwrap();
        assert_eq!(profiles["activeProfile"], "Gaming");
        assert_eq!(profiles["triggers"]["Gaming"]["programs"][0], "steam");
        assert_eq!(profiles["pcLimits"]["Gaming"]["downloadBytesPerSecond"], 5000);

        let bad_trigger = r#"{"version":1,"profiles":{"profiles":["Default","Gaming"],"triggers":{"Nope":{"programs":[]}}}}"#;
        assert!(SetupBackup::parse(bad_trigger).unwrap_err().contains("no profile \"Nope\""));
        let bad_limit = r#"{"version":1,"profiles":{"profiles":["Default","Gaming"],"pcLimits":{"Gaming":{"downloadBytesPerSecond":-5}}}}"#;
        assert!(SetupBackup::parse(bad_limit).unwrap_err().contains("negative"));
    }
}
