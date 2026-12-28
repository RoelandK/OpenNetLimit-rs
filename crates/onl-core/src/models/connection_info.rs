use super::utc_now;
use crate::impl_json_enum;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[repr(i64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TransportProtocol {
    #[default]
    Tcp = 0,
    Udp = 1,
    Other = 2,
}

impl_json_enum!(TransportProtocol {
    Tcp = 0,
    Udp = 1,
    Other = 2,
});

impl TransportProtocol {
    pub fn as_protocol_str(self) -> &'static str {
        match self {
            TransportProtocol::Tcp => "TCP",
            TransportProtocol::Udp => "UDP",
            TransportProtocol::Other => "Other",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlowKey {
    pub protocol: TransportProtocol,
    pub local_address: IpAddr,
    pub local_port: u16,
    pub remote_address: IpAddr,
    pub remote_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionInfo {
    pub flow_key: FlowKey,
    pub process_id: u32,
    #[serde(default)]
    pub process_name: String,
    #[serde(default)]
    pub process_path: Option<String>,
    #[serde(default = "utc_now")]
    pub established_at: DateTime<Utc>,
    /// When the process with `process_id` was last known to be the one named here.
    #[serde(default = "utc_now")]
    pub identified_at: DateTime<Utc>,
    #[serde(default)]
    pub closed_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub bytes_sent: i64,
    #[serde(default)]
    pub bytes_received: i64,
    /// Download rate over the last sampling window, 0 until the first sample.
    #[serde(default)]
    pub current_download_bytes_per_second: i64,
    /// Upload rate over the last sampling window, 0 until the first sample.
    #[serde(default)]
    pub current_upload_bytes_per_second: i64,
}

impl ConnectionInfo {
    pub fn is_ipv6(&self) -> bool {
        self.flow_key.local_address.is_ipv6()
    }

    pub fn is_active(&self) -> bool {
        self.closed_at.is_none()
    }

    pub fn add_bytes_sent(&mut self, count: i64) {
        self.bytes_sent = self.bytes_sent.saturating_add(count);
    }

    pub fn add_bytes_received(&mut self, count: i64) {
        self.bytes_received = self.bytes_received.saturating_add(count);
    }
}
