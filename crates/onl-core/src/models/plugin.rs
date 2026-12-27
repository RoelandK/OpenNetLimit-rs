use super::utc_now;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub enabled: bool,
    pub event_subscriptions: Vec<String>,
    pub webhook_url: Option<String>,
    /// Whether the address goes on after what `webhook_url` shows. The pipe and REST list only
    /// the scheme and host, since a webhook's address works like a password.
    #[serde(default)]
    pub webhook_path_hidden: bool,
}

impl Default for PluginManifest {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            version: "1.0.0".to_string(),
            enabled: true,
            event_subscriptions: Vec::new(),
            webhook_url: None,
            webhook_path_hidden: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PluginDispatchEnvelope {
    pub plugin_id: String,
    pub event_type: String,
    pub timestamp: DateTime<Utc>,
    pub payload: Option<serde_json::Value>,
}

impl Default for PluginDispatchEnvelope {
    fn default() -> Self {
        Self {
            plugin_id: String::new(),
            event_type: String::new(),
            timestamp: Utc::now(),
            payload: None,
        }
    }
}
