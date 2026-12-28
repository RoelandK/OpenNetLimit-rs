use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// A connection decision the engine logged, before it is written to the history database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ConnectionEventRecord {
    pub timestamp: DateTime<Utc>,
    pub process_id: u32,
    pub process_name: String,
    pub action: String,
    pub protocol: String,
    pub local_endpoint: String,
    pub remote_endpoint: String,
    pub remote_domain: Option<String>,
    pub rule_name: Option<String>,
}

impl Default for ConnectionEventRecord {
    fn default() -> Self {
        Self {
            timestamp: Utc::now(),
            process_id: 0,
            process_name: String::new(),
            action: String::new(),
            protocol: String::new(),
            local_endpoint: String::new(),
            remote_endpoint: String::new(),
            remote_domain: None,
            rule_name: None,
        }
    }
}

/// A connection decision from the persisted history, with its database id as `sequence`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ConnectionHistoryEvent {
    pub sequence: i64,
    pub timestamp: DateTime<Utc>,
    pub process_id: u32,
    pub process_name: String,
    pub action: String,
    pub protocol: String,
    pub local_endpoint: String,
    pub remote_endpoint: String,
    pub remote_domain: Option<String>,
    /// Friendly name the user gave the remote IP, when one is saved.
    pub remote_ip_name: Option<String>,
    pub rule_name: Option<String>,
}

impl Default for ConnectionHistoryEvent {
    fn default() -> Self {
        Self {
            sequence: 0,
            timestamp: Utc::now(),
            process_id: 0,
            process_name: String::new(),
            action: String::new(),
            protocol: String::new(),
            local_endpoint: String::new(),
            remote_endpoint: String::new(),
            remote_domain: None,
            remote_ip_name: None,
            rule_name: None,
        }
    }
}

/// Filters for a persisted connection-history query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ConnectionHistoryQuery {
    pub days: i32,
    pub limit: usize,
    pub process: Option<String>,
    pub host: Option<String>,
    pub action: Option<String>,
}

impl Default for ConnectionHistoryQuery {
    fn default() -> Self {
        Self {
            days: 7,
            limit: 500,
            process: None,
            host: None,
            action: None,
        }
    }
}

impl ConnectionHistoryQuery {
    /// Keeps the query inside the ranges the database and UI handle.
    pub fn normalized(mut self) -> Self {
        self.days = self.days.clamp(1, 3650);
        self.limit = self.limit.clamp(1, 5_000);
        self.process = clean_text(self.process);
        self.host = clean_text(self.host);
        self.action = clean_text(self.action);
        self
    }
}

/// Filters for a host-history query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct HostHistoryQuery {
    pub days: i32,
    pub limit: usize,
}

impl Default for HostHistoryQuery {
    fn default() -> Self {
        Self { days: 30, limit: 50 }
    }
}

impl HostHistoryQuery {
    pub fn normalized(mut self) -> Self {
        self.days = self.days.clamp(1, 3650);
        self.limit = self.limit.clamp(1, 1_000);
        self
    }
}

fn clean_text(value: Option<String>) -> Option<String> {
    value
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
}

/// One connection flow as stored for host and connection history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ConnectionFlowRecord {
    pub protocol: String,
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: String,
    pub remote_port: u16,
    pub established_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub process_id: u32,
    pub process_name: String,
    pub process_path: Option<String>,
    /// Domain name when one was seen, otherwise the reverse-DNS name when resolved.
    pub host: Option<String>,
    pub bytes_received: i64,
    pub bytes_sent: i64,
}

impl Default for ConnectionFlowRecord {
    fn default() -> Self {
        Self {
            protocol: String::new(),
            local_address: String::new(),
            local_port: 0,
            remote_address: String::new(),
            remote_port: 0,
            established_at: Utc::now(),
            last_seen_at: Utc::now(),
            process_id: 0,
            process_name: String::new(),
            process_path: None,
            host: None,
            bytes_received: 0,
            bytes_sent: 0,
        }
    }
}

/// One app's share of a host's recorded traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostAppUsage {
    pub process_name: String,
    pub bytes_received: i64,
    pub bytes_sent: i64,
    pub connections: i64,
    pub last_seen: DateTime<Utc>,
}

/// One host (domain name when known, else IP) with its traffic summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostUsageEntry {
    pub host: String,
    /// Friendly name when `host` is an IP address the user named.
    #[serde(default)]
    pub ip_name: Option<String>,
    pub bytes_received: i64,
    pub bytes_sent: i64,
    pub connections: i64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub apps: Vec<HostAppUsage>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_normalizes_ranges_and_blank_filters() {
        let query = ConnectionHistoryQuery {
            days: 0,
            limit: 99_999,
            process: Some("  steam  ".into()),
            host: Some("   ".into()),
            action: Some(" Blocked ".into()),
        }
        .normalized();
        assert_eq!(query.days, 1);
        assert_eq!(query.limit, 5_000);
        assert_eq!(query.process.as_deref(), Some("steam"));
        assert_eq!(query.host, None);
        assert_eq!(query.action.as_deref(), Some("Blocked"));

        let old: ConnectionHistoryQuery = serde_json::from_str("{}").unwrap();
        assert_eq!(old.days, 7);
        assert_eq!(old.limit, 500);

        let hosts = HostHistoryQuery::default().normalized();
        assert_eq!((hosts.days, hosts.limit), (30, 50));
        let hosts = HostHistoryQuery { days: 0, limit: 0 }.normalized();
        assert_eq!((hosts.days, hosts.limit), (1, 1));
    }

    #[test]
    fn history_event_uses_camel_case_and_defaults() {
        let old: ConnectionHistoryEvent =
            serde_json::from_str(r#"{"processName":"steam","remoteEndpoint":"1.2.3.4:443"}"#).unwrap();
        assert_eq!(old.process_name, "steam");
        assert_eq!(old.sequence, 0);
        let json = serde_json::to_value(ConnectionHistoryEvent {
            sequence: 12,
            process_name: "steam".into(),
            remote_domain: Some("example.com".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(json["sequence"], 12);
        assert_eq!(json["remoteDomain"], "example.com");
        assert_eq!(json["processName"], "steam");
    }
}
