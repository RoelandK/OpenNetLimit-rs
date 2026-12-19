use super::{traffic_priority::TrafficPriority, utc_now};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessTrafficInfo {
    pub process_id: u32,
    #[serde(default)]
    pub process_name: String,
    #[serde(default)]
    pub process_path: Option<String>,
    /// The first of `services`, kept for clients that read one name.
    #[serde(default)]
    pub service_name: Option<String>,
    /// The Windows services running in the process, null when there are none or they aren't known yet.
    #[serde(default)]
    pub services: Option<Vec<String>>,
    /// Windows' own: no rule blocks or slows it.
    #[serde(default)]
    pub is_protected: bool,
    /// The services in it that Windows networking needs (DNS, DHCP and the like), which no rule slows.
    #[serde(default)]
    pub networking_services: Option<Vec<String>>,
    #[serde(default)]
    pub appx_package: Option<String>,
    #[serde(default)]
    pub current_download_bytes_per_second: i64,
    #[serde(default)]
    pub current_upload_bytes_per_second: i64,
    #[serde(default)]
    pub total_bytes_received: i64,
    #[serde(default)]
    pub total_bytes_sent: i64,
    #[serde(default)]
    pub download_limit_bytes_per_second: Option<i64>,
    #[serde(default)]
    pub upload_limit_bytes_per_second: Option<i64>,
    /// Every packet it sends or gets is dropped: a Block rule on it, or a used-up quota that blocks.
    #[serde(default)]
    pub is_blocked: bool,
    /// How it shares the whole-PC limit, from the rule in force on it.
    #[serde(default)]
    pub traffic_priority: TrafficPriority,
    #[serde(default)]
    pub active_connection_count: i32,
    #[serde(default = "utc_now")]
    pub first_seen_at: DateTime<Utc>,
    #[serde(default = "utc_now")]
    pub last_activity_at: DateTime<Utc>,

    /// `first_seen_at` by the tick count, when the monitor read it.
    #[serde(skip)]
    pub first_seen_at_tick_ms: Option<i64>,

    /// When the oldest name behind its bytes was read, with the tick count it was read at.
    #[serde(skip)]
    pub named_since: Option<(DateTime<Utc>, Option<i64>)>,
}

impl Default for ProcessTrafficInfo {
    fn default() -> Self {
        Self {
            process_id: 0,
            process_name: String::new(),
            process_path: None,
            service_name: None,
            services: None,
            is_protected: false,
            networking_services: None,
            appx_package: None,
            current_download_bytes_per_second: 0,
            current_upload_bytes_per_second: 0,
            total_bytes_received: 0,
            total_bytes_sent: 0,
            download_limit_bytes_per_second: None,
            upload_limit_bytes_per_second: None,
            is_blocked: false,
            traffic_priority: TrafficPriority::Normal,
            active_connection_count: 0,
            first_seen_at: Utc::now(),
            last_activity_at: Utc::now(),
            first_seen_at_tick_ms: None,
            named_since: None,
        }
    }
}

impl ProcessTrafficInfo {
    pub fn add_bytes_received(&mut self, count: i64) {
        self.total_bytes_received = self.total_bytes_received.saturating_add(count);
    }

    pub fn add_bytes_sent(&mut self, count: i64) {
        self.total_bytes_sent = self.total_bytes_sent.saturating_add(count);
    }

    /// Notes bytes that came with a name read at `named_at` (and at `named_at_tick_ms` by the
    /// tick count when known), keeping the oldest name.
    pub fn named_by(&mut self, named_at: DateTime<Utc>, named_at_tick_ms: Option<i64>) {
        let older = match self.named_since {
            None => true,
            Some((seen_utc, seen_tick)) => match (named_at_tick_ms, seen_tick) {
                (Some(ms), Some(seen_ms)) => ms < seen_ms,
                _ => named_at < seen_utc,
            },
        };
        if older {
            self.named_since = Some((named_at, named_at_tick_ms));
        }
    }
}
