use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// One app remembered so its first internet connection is only announced once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KnownApp {
    pub key: String,
    pub name: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "Utc::now")]
    pub first_seen_at: DateTime<Utc>,
}

/// The payload of `known-apps.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct KnownAppsFile {
    pub apps: Vec<KnownApp>,
}

/// An informational alert fired the first time an app moves internet traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct NewAppEvent {
    #[serde(default = "Uuid::new_v4")]
    pub id: Uuid,
    #[serde(default = "Utc::now")]
    pub first_seen_at: DateTime<Utc>,
    #[serde(default)]
    pub process_id: u32,
    #[serde(default)]
    pub process_name: String,
    #[serde(default)]
    pub process_path: Option<String>,
    #[serde(default)]
    pub message: String,
}

impl Default for NewAppEvent {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4(),
            first_seen_at: Utc::now(),
            process_id: 0,
            process_name: String::new(),
            process_path: None,
            message: String::new(),
        }
    }
}

/// The `NEW_APP_ALERTS` response and the `notifications.json` shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct NewAppAlertsStatus {
    pub enabled: bool,
    pub events: Vec<NewAppEvent>,
}

impl Default for NewAppAlertsStatus {
    fn default() -> Self {
        Self {
            enabled: true,
            events: Vec::new(),
        }
    }
}
