use super::{process_traffic::ProcessTrafficInfo, utc_now};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficSnapshot {
    #[serde(default = "utc_now")]
    pub timestamp: DateTime<Utc>,
    #[serde(default)]
    pub processes: Vec<ProcessTrafficInfo>,
    #[serde(default)]
    pub total_download_bytes_per_second: i64,
    #[serde(default)]
    pub total_upload_bytes_per_second: i64,
    /// The internet line's share of the download speed, leaving out VPN repeats and traffic
    /// within this PC.
    #[serde(default)]
    pub internet_download_bytes_per_second: i64,
    /// `internet_download_bytes_per_second` for uploads.
    #[serde(default)]
    pub internet_upload_bytes_per_second: i64,
}

impl Default for TrafficSnapshot {
    fn default() -> Self {
        Self {
            timestamp: Utc::now(),
            processes: Vec::new(),
            total_download_bytes_per_second: 0,
            total_upload_bytes_per_second: 0,
            internet_download_bytes_per_second: 0,
            internet_upload_bytes_per_second: 0,
        }
    }
}

/// Raw byte deltas transferred since the previous `TakeUsage()` call, used to persist
/// hourly/daily traffic history without overloading per-second rate fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficUsageDelta {
    #[serde(default = "utc_now")]
    pub timestamp: DateTime<Utc>,
    #[serde(default)]
    pub processes: Vec<ProcessUsageDelta>,
    /// What the PC moved, leaving out bytes repeated inside a VPN's tunnel or on its carrier.
    #[serde(default)]
    pub total_bytes_received: i64,
    #[serde(default)]
    pub total_bytes_sent: i64,
    /// How fast the internet line ran over the interval, on average. 0 when that says nothing about
    /// the line: too short an interval, or the whole-PC limit was holding it.
    #[serde(default)]
    pub line_download_bytes_per_second: i64,
    #[serde(default)]
    pub line_upload_bytes_per_second: i64,
}

impl Default for TrafficUsageDelta {
    fn default() -> Self {
        Self {
            timestamp: Utc::now(),
            processes: Vec::new(),
            total_bytes_received: 0,
            total_bytes_sent: 0,
            line_download_bytes_per_second: 0,
            line_upload_bytes_per_second: 0,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessUsageDelta {
    pub process_id: u32,
    pub process_name: String,
    pub bytes_received: i64,
    pub bytes_sent: i64,
    /// The part of `bytes_received` that came from the local network.
    #[serde(default)]
    pub local_bytes_received: i64,
    /// The part of `bytes_sent` that went to the local network.
    #[serde(default)]
    pub local_bytes_sent: i64,
    /// The part of `bytes_received` that counts for the PC elsewhere. None of it is in the local part.
    #[serde(default)]
    pub repeated_bytes_received: i64,
    /// `repeated_bytes_received` for uploads.
    #[serde(default)]
    pub repeated_bytes_sent: i64,
}
