//! Advanced mode URL logging: observed hostnames and plaintext HTTP request URLs.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// URL log rows are kept as long as persisted connection events (7 days).
pub const URL_LOG_RETENTION_DAYS: i32 = 7;

/// One observed URL or TLS hostname, in the SQLite URL log or on its way there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct UrlLogEntry {
    pub sequence: i64,
    pub timestamp: DateTime<Utc>,
    /// `Outbound` for local apps requesting a remote server, `Inbound` for remote clients
    /// requesting a local listener.
    pub direction: String,
    pub process_id: u32,
    pub process_name: String,
    pub protocol: String,
    pub local_endpoint: String,
    pub remote_endpoint: String,
    /// Host name from the HTTP Host header or TLS SNI, else the remote address.
    pub host: String,
    /// Full URL for plaintext HTTP, or `https://host/` for a TLS ClientHello host name.
    pub url: String,
    /// `http` or `tls`.
    pub source: String,
}

impl Default for UrlLogEntry {
    fn default() -> Self {
        Self {
            sequence: 0,
            timestamp: Utc::now(),
            direction: String::new(),
            process_id: 0,
            process_name: String::new(),
            protocol: String::new(),
            local_endpoint: String::new(),
            remote_endpoint: String::new(),
            host: String::new(),
            url: String::new(),
            source: String::new(),
        }
    }
}

/// Filters for reading the persisted URL log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct UrlLogQuery {
    pub days: i32,
    pub limit: usize,
    pub direction: Option<String>,
    pub process: Option<String>,
    pub search: Option<String>,
}

impl Default for UrlLogQuery {
    fn default() -> Self {
        Self {
            days: URL_LOG_RETENTION_DAYS,
            limit: 500,
            direction: None,
            process: None,
            search: None,
        }
    }
}

impl UrlLogQuery {
    pub fn normalized(mut self) -> Self {
        self.days = self.days.clamp(1, 3650);
        self.limit = self.limit.clamp(1, 5_000);
        self.direction = self
            .direction
            .map(|value| value.trim().to_ascii_lowercase())
            .and_then(|value| match value.as_str() {
                "out" | "outbound" | "outgoing" => Some("Outbound".to_string()),
                "in" | "inbound" | "incoming" => Some("Inbound".to_string()),
                _ => None,
            });
        self.process = clean_text(self.process);
        self.search = clean_text(self.search);
        self
    }
}

fn clean_text(value: Option<String>) -> Option<String> {
    value
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
}

/// The `advanced.json` shape and the URL-log toggle reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct UrlLogSettings {
    /// Advanced mode: record observed URLs/hostnames in `traffic.db`. Off by default.
    pub url_logging: bool,
}

impl Default for UrlLogSettings {
    fn default() -> Self {
        Self { url_logging: false }
    }
}

/// Change sent through `SET_URL_LOGGING` / `PUT /api/v1/url-log`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct UrlLogSettingsChange {
    pub url_logging: Option<bool>,
}

impl UrlLogSettingsChange {
    pub fn is_empty(&self) -> bool {
        self.url_logging.is_none()
    }

    pub fn apply_to(self, mut settings: UrlLogSettings) -> UrlLogSettings {
        if let Some(enabled) = self.url_logging {
            settings.url_logging = enabled;
        }
        settings
    }
}

/// The `URL_LOG` / `GET /api/v1/url-log` reply.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct UrlLogStatus {
    pub enabled: bool,
    pub entries: Vec<UrlLogEntry>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_normalizes_ranges_and_directions() {
        let query = UrlLogQuery {
            days: 0,
            limit: 99_999,
            direction: Some(" out ".into()),
            process: Some("  msedge ".into()),
            search: Some("   ".into()),
        }
        .normalized();
        assert_eq!(query.days, 1);
        assert_eq!(query.limit, 5_000);
        assert_eq!(query.direction.as_deref(), Some("Outbound"));
        assert_eq!(query.process.as_deref(), Some("msedge"));
        assert_eq!(query.search, None);
        assert_eq!(
            UrlLogQuery {
                direction: Some("incoming".into()),
                ..Default::default()
            }
            .normalized()
            .direction
            .as_deref(),
            Some("Inbound")
        );
        assert_eq!(
            UrlLogQuery {
                direction: Some("sideways".into()),
                ..Default::default()
            }
            .normalized()
            .direction,
            None
        );
        let old: UrlLogQuery = serde_json::from_str("{}").unwrap();
        assert_eq!(old.days, 7);
        assert_eq!(old.limit, 500);
    }

    #[test]
    fn settings_default_off_and_camel_case_round_trip() {
        let default = UrlLogSettings::default();
        assert!(!default.url_logging);
        let json = serde_json::to_string(&default).unwrap();
        assert_eq!(json, r#"{"urlLogging":false}"#);
        let changed = UrlLogSettingsChange {
            url_logging: Some(true),
        }
        .apply_to(default);
        assert!(changed.url_logging);
        let change: UrlLogSettingsChange = serde_json::from_str(r#"{"urlLogging":true}"#).unwrap();
        assert_eq!(change.url_logging, Some(true));
        assert!(UrlLogSettingsChange::default().is_empty());
    }

    #[test]
    fn entry_defaults_and_camel_case_fields() {
        let old: UrlLogEntry = serde_json::from_str(r#"{"url":"http://example.com/a"}"#).unwrap();
        assert_eq!(old.url, "http://example.com/a");
        assert_eq!(old.sequence, 0);
        let json = serde_json::to_value(UrlLogEntry {
            direction: "Outbound".into(),
            process_name: "browser".into(),
            host: "example.com".into(),
            source: "http".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(json["direction"], "Outbound");
        assert_eq!(json["processName"], "browser");
        assert_eq!(json["source"], "http");
    }
}
