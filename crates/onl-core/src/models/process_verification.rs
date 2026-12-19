use super::utc_now;
use crate::impl_json_enum;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[repr(i64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ProcessVerificationStatus {
    NotConfigured = 0,
    FileNotFound = 1,
    AccessDenied = 2,
    #[default]
    Unknown = 3,
    Clean = 4,
    Suspicious = 5,
    Malicious = 6,
    Error = 7,
}

impl_json_enum!(ProcessVerificationStatus {
    NotConfigured = 0,
    FileNotFound = 1,
    AccessDenied = 2,
    Unknown = 3,
    Clean = 4,
    Suspicious = 5,
    Malicious = 6,
    Error = 7,
});

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ProcessVerificationInfo {
    pub source: String,
    pub process_path: Option<String>,
    pub sha256: Option<String>,
    pub status: ProcessVerificationStatus,
    pub harmless: i32,
    pub malicious: i32,
    pub suspicious: i32,
    pub undetected: i32,
    pub timeout: i32,
    pub summary: Option<String>,
    pub permalink: Option<String>,
    pub error: Option<String>,
    pub checked_at: DateTime<Utc>,
    pub from_cache: bool,
}

impl Default for ProcessVerificationInfo {
    fn default() -> Self {
        Self {
            source: "VirusTotal".to_string(),
            process_path: None,
            sha256: None,
            status: ProcessVerificationStatus::Unknown,
            harmless: 0,
            malicious: 0,
            suspicious: 0,
            undetected: 0,
            timeout: 0,
            summary: None,
            permalink: None,
            error: None,
            checked_at: Utc::now(),
            from_cache: false,
        }
    }
}
