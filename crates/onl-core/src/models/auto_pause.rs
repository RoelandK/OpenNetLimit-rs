use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;

/// User-editable list of process names (e.g. anti-cheat games) that automatically pause WinDivert
/// interception while running and resume once all listed processes exit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AutoPauseConfig {
    pub enabled: bool,
    pub processes: Vec<String>,
}

impl Default for AutoPauseConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            processes: Vec::new(),
        }
    }
}

impl AutoPauseConfig {
    pub const MAX_ENTRIES: usize = 128;
    pub const MAX_NAME_LENGTH: usize = 128;

    pub fn normalized(&self) -> Self {
        Self {
            enabled: self.enabled,
            processes: Self::normalize_process_names(&self.processes),
        }
    }

    pub fn normalize_process_names(names: &[String]) -> Vec<String> {
        let mut result = Vec::new();
        let mut seen = HashSet::new();
        for raw in names {
            let Some(normalized) = Self::normalize_single_name(raw) else {
                continue;
            };
            if !seen.insert(normalized.to_ascii_lowercase()) {
                continue;
            }
            result.push(normalized);
            if result.len() >= Self::MAX_ENTRIES {
                break;
            }
        }
        result
    }

    pub fn normalize_single_name(raw: &str) -> Option<String> {
        if raw.trim().is_empty() {
            return None;
        }
        let trimmed = raw.trim();
        let trimmed = if trimmed.to_ascii_lowercase().ends_with(".exe") {
            trimmed[..trimmed.len() - 4].trim()
        } else {
            trimmed
        };
        if trimmed.is_empty() || trimmed.chars().count() > Self::MAX_NAME_LENGTH {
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

    pub fn parse_process_list(text: &str) -> Vec<String> {
        if text.trim().is_empty() {
            return Vec::new();
        }
        let parts: Vec<String> = text
            .split(['\r', '\n', ',', ';'])
            .filter(|part| !part.is_empty())
            .map(str::to_string)
            .collect();
        Self::normalize_process_names(&parts)
    }

    /// What's in `text` that can't be a process name, so it can be pointed out instead of dropped.
    pub fn invalid_names(text: &str) -> Vec<String> {
        if text.trim().is_empty() {
            return Vec::new();
        }
        text.split(['\r', '\n', ',', ';'])
            .filter(|name| !name.is_empty() && !name.trim().is_empty())
            .filter(|name| Self::normalize_single_name(name).is_none())
            .map(|name| name.trim().to_string())
            .collect()
    }

    fn invalid_names_in(names: &[String]) -> Vec<String> {
        names
            .iter()
            .filter(|name| {
                !name.trim().is_empty() && Self::normalize_single_name(name).is_none()
            })
            .map(|name| name.trim().to_string())
            .collect()
    }

    /// Reads a change to `current`. A field that isn't sent keeps its value: a list sent on its
    /// own doesn't turn auto-pause back on, and turning it off doesn't empty the list. A name that
    /// can't be a process is an error, since a dropped one would leave its game unwatched.
    pub fn apply_json(json: &str, current: &AutoPauseConfig) -> Result<AutoPauseConfig, String> {
        let mut config = Self::parse_json(json)?;
        let value: Value = serde_json::from_str(json).map_err(|e| format!("invalid JSON: {e}"))?;
        let Some(object) = value.as_object() else {
            return Err("auto-pause configuration must be a JSON object".to_string());
        };
        let mut has_enabled = false;
        let mut processes_value: Option<&Value> = None;
        for (key, value) in object {
            if key.eq_ignore_ascii_case("enabled") && value.is_boolean() {
                has_enabled = true;
            } else if key.eq_ignore_ascii_case("processes") && value.is_array() {
                processes_value = Some(value);
            }
        }
        if !has_enabled {
            config.enabled = current.enabled;
        }
        match processes_value {
            None => config.processes = current.processes.clone(),
            Some(value) => {
                let names: Vec<String> = value
                    .as_array()
                    .map(|items| {
                        items
                            .iter()
                            .map(|item| item.as_str().unwrap_or("").to_string())
                            .collect()
                    })
                    .unwrap_or_default();
                let invalid = Self::invalid_names_in(&names);
                if !invalid.is_empty() {
                    return Err(format!("not a process name: {}", invalid.join(", ")));
                }
            }
        }
        Ok(config)
    }

    pub fn format_process_list(names: &[String]) -> String {
        Self::normalize_process_names(names).join(if cfg!(windows) { "\r\n" } else { "\n" })
    }

    pub fn parse_json(json: &str) -> Result<AutoPauseConfig, String> {
        if json.trim().is_empty() {
            return Err("auto-pause configuration JSON is required".to_string());
        }
        let value: Value = serde_json::from_str(json).map_err(|e| format!("invalid JSON: {e}"))?;
        let Some(object) = value.as_object() else {
            return Err("auto-pause configuration must be a JSON object".to_string());
        };
        let mut has_enabled = false;
        let mut has_processes = false;
        for (key, value) in object {
            if key.eq_ignore_ascii_case("error") {
                return Err("auto-pause payload is an error response".to_string());
            }
            if key.eq_ignore_ascii_case("enabled") && value.is_boolean() {
                has_enabled = true;
            } else if key.eq_ignore_ascii_case("processes") && value.is_array() {
                has_processes = true;
            }
        }
        if !has_enabled && !has_processes {
            return Err("auto-pause configuration must specify enabled or processes".to_string());
        }

        let mut enabled = true;
        let mut processes = Vec::new();
        for (key, value) in object {
            if key.eq_ignore_ascii_case("enabled") {
                match value {
                    Value::Bool(b) => enabled = *b,
                    _ => return Err("invalid JSON: enabled must be true or false".to_string()),
                }
            } else if key.eq_ignore_ascii_case("processes") {
                match value {
                    Value::Array(items) => {
                        for item in items {
                            match item {
                                Value::String(name) => processes.push(name.clone()),
                                _ => {
                                    return Err(
                                        "invalid JSON: processes must be a list of names"
                                            .to_string(),
                                    )
                                }
                            }
                        }
                    }
                    Value::Null => {}
                    _ => {
                        return Err(
                            "invalid JSON: processes must be a list of names".to_string()
                        )
                    }
                }
            }
        }
        if processes.len() > Self::MAX_ENTRIES {
            return Err(format!(
                "auto-pause watchlist cannot exceed {} entries",
                Self::MAX_ENTRIES
            ));
        }
        Ok(Self { enabled, processes }.normalized())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_process_list_normalizes_dedups_and_drops_invalid() {
        let parsed = AutoPauseConfig::parse_process_list(
            "VALORANT-Win64-Shipping.exe\r\ncod.EXE, valorant-win64-shipping, bad*name, C:\\evil\\a.exe, vgc",
        );
        assert_eq!(parsed, vec!["VALORANT-Win64-Shipping", "cod", "vgc"]);
        assert_eq!(
            AutoPauseConfig::invalid_names("vgc\r\nC:\\Games\\game.exe\r\n"),
            vec![r"C:\Games\game.exe"]
        );
    }

    #[test]
    fn parse_json_accepts_case_insensitive_names_and_refuses_errors() {
        let cfg = AutoPauseConfig::parse_json(r#"{"Enabled":true,"Processes":["vgc.exe"]}"#).unwrap();
        assert!(cfg.enabled);
        assert_eq!(cfg.processes, vec!["vgc"]);
        assert!(AutoPauseConfig::parse_json("[]").is_err());
        assert!(AutoPauseConfig::parse_json(r#"{"Error":"busy","enabled":true}"#).is_err());
        assert!(AutoPauseConfig::parse_json("{}").is_err());
        assert!(AutoPauseConfig::parse_json("").is_err());
    }

    #[test]
    fn apply_keeps_unnamed_fields() {
        let current = AutoPauseConfig { enabled: false, processes: vec!["cod".into()] };
        let next = AutoPauseConfig::apply_json(r#"{"processes":["vgc"]}"#, &current).unwrap();
        assert!(!next.enabled);
        assert_eq!(next.processes, vec!["vgc"]);
        let next = AutoPauseConfig::apply_json(r#"{"enabled":true}"#, &current).unwrap();
        assert!(next.enabled);
        assert_eq!(next.processes, vec!["cod"]);
        let next = AutoPauseConfig::apply_json(r#"{"Enabled":true,"Processes":[]}"#, &current).unwrap();
        assert!(next.enabled);
        assert!(next.processes.is_empty());
        let next = AutoPauseConfig::apply_json(r#"{"enabled":true,"processes":null}"#, &current).unwrap();
        assert_eq!(next.processes, vec!["cod"]);
        let error = AutoPauseConfig::apply_json(
            r#"{"processes":["vgc","C:\\Games\\game.exe"," "]}"#,
            &current,
        )
        .unwrap_err();
        assert!(error.contains(r"C:\Games\game.exe"), "{error}");
    }
}
