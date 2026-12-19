use onl_core::models::FlowKey;
use std::net::IpAddr;

/// A packet key is (source, destination). Outbound packets leave from the local end and
/// inbound packets arrive from the remote end, so the sides swap with direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PacketEndpoints {
    pub local_address: IpAddr,
    pub local_port: u16,
    pub remote_address: IpAddr,
    pub remote_port: u16,
}

impl PacketEndpoints {
    pub fn from(packet_key: &FlowKey, is_outbound: bool) -> Self {
        if is_outbound {
            Self {
                local_address: packet_key.local_address,
                local_port: packet_key.local_port,
                remote_address: packet_key.remote_address,
                remote_port: packet_key.remote_port,
            }
        } else {
            Self {
                local_address: packet_key.remote_address,
                local_port: packet_key.remote_port,
                remote_address: packet_key.local_address,
                remote_port: packet_key.local_port,
            }
        }
    }
}
