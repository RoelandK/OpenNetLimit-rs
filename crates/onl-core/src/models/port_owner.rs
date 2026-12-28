use serde::{Deserialize, Serialize};

/// A local TCP or UDP socket and the process that owns it, from the OS socket tables.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PortOwner {
    /// "Tcp" or "Udp".
    pub protocol: String,
    pub local_address: String,
    pub local_port: u16,
    pub process_id: u32,
    pub process_name: String,
    pub process_path: Option<String>,
}
