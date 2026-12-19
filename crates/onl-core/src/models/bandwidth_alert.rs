use super::{
    bandwidth_rule::RuleDirection, process_traffic::ProcessTrafficInfo, utc_now,
};
use crate::{normalize_process_name, wildcard_match};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;

fn de_process_name<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    let value = Option::<String>::deserialize(deserializer)?;
    Ok(normalize_process_name(value.as_deref()))
}

fn de_process_path<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    let value = Option::<String>::deserialize(deserializer)?;
    Ok(value.and_then(|v| {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BandwidthAlertRule {
    #[serde(default = "Uuid::new_v4")]
    pub id: Uuid,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, deserialize_with = "de_process_name")]
    pub process_name: Option<String>,
    /// A blank path (REST, the pipe or an imported file can send one) means no path.
    #[serde(default, deserialize_with = "de_process_path")]
    pub process_path: Option<String>,
    #[serde(default)]
    pub direction: RuleDirection,
    #[serde(default)]
    pub threshold_bytes_per_second: i64,
    #[serde(default = "default_cooldown")]
    pub cooldown_seconds: i32,
}

fn default_true() -> bool {
    true
}

fn default_cooldown() -> i32 {
    300
}

impl Default for BandwidthAlertRule {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4(),
            name: String::new(),
            enabled: true,
            process_name: None,
            process_path: None,
            direction: RuleDirection::Both,
            threshold_bytes_per_second: 0,
            cooldown_seconds: 300,
        }
    }
}

impl BandwidthAlertRule {
    pub fn matches(&self, process: &ProcessTrafficInfo) -> bool {
        if !self.enabled || self.threshold_bytes_per_second <= 0 {
            return false;
        }

        if let (Some(rule_path), Some(process_path)) = (&self.process_path, &process.process_path) {
            if rule_path.contains('*') || rule_path.contains('?') {
                return wildcard_match(process_path, rule_path);
            }
            return process_path.eq_ignore_ascii_case(rule_path);
        }

        if let Some(name) = &self.process_name {
            return process.process_name.eq_ignore_ascii_case(name);
        }

        // An alert on a path alone says nothing about a process whose path can't be read
        // (protected and system processes). One on neither watches every app.
        self.process_path.is_none()
    }

    pub fn observed_bytes_per_second(&self, process: &ProcessTrafficInfo) -> i64 {
        match self.direction {
            RuleDirection::Download => process.current_download_bytes_per_second,
            RuleDirection::Upload => process.current_upload_bytes_per_second,
            RuleDirection::Both => {
                process.current_download_bytes_per_second + process.current_upload_bytes_per_second
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BandwidthAlertEvent {
    #[serde(default = "Uuid::new_v4")]
    pub id: Uuid,
    pub rule_id: Uuid,
    #[serde(default)]
    pub rule_name: String,
    pub process_id: u32,
    #[serde(default)]
    pub process_name: String,
    #[serde(default)]
    pub process_path: Option<String>,
    #[serde(default)]
    pub direction: RuleDirection,
    pub observed_bytes_per_second: i64,
    pub threshold_bytes_per_second: i64,
    #[serde(default = "utc_now")]
    pub triggered_at: DateTime<Utc>,
    #[serde(default)]
    pub message: String,
}

impl Default for BandwidthAlertEvent {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4(),
            rule_id: Uuid::nil(),
            rule_name: String::new(),
            process_id: 0,
            process_name: String::new(),
            process_path: None,
            direction: RuleDirection::Both,
            observed_bytes_per_second: 0,
            threshold_bytes_per_second: 0,
            triggered_at: Utc::now(),
            message: String::new(),
        }
    }
}
