//! "Which process is using a port?": local TCP/UDP sockets from the OS tables with their owner.

use serde::Deserialize;

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PortRow {
    pub protocol: String,
    pub local_address: String,
    pub local_port: u16,
    pub process_id: u32,
    pub process_name: String,
    #[serde(default)]
    pub process_path: Option<String>,
}

impl PortRow {
    pub fn local_endpoint(&self) -> String {
        if self.local_address.contains(':') {
            format!("[{}]:{}", self.local_address, self.local_port)
        } else {
            format!("{}:{}", self.local_address, self.local_port)
        }
    }

    pub fn matches_query(&self, needle: &str) -> bool {
        let needle = needle.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return true;
        }
        // A plain number matches the port or the process ID.
        if needle.chars().all(|c| c.is_ascii_digit()) {
            if needle == self.local_port.to_string() || needle == self.process_id.to_string() {
                return true;
            }
        }
        self.local_port.to_string().contains(&needle)
            || self.process_id.to_string().contains(&needle)
            || self.process_name.to_ascii_lowercase().contains(&needle)
            || self.local_address.to_ascii_lowercase().contains(&needle)
            || self.protocol.to_ascii_lowercase().contains(&needle)
            || self.local_endpoint().to_ascii_lowercase().contains(&needle)
    }
}

#[derive(Clone, Debug, Default)]
pub struct PortLookupState {
    pub open: bool,
    pub query: String,
    pub rows: Vec<PortRow>,
    pub loading: bool,
    pub loaded: bool,
    pub error: Option<String>,
}

impl PortLookupState {
    pub fn visible(&self) -> Vec<&PortRow> {
        self.rows.iter().filter(|row| row.matches_query(&self.query)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row() -> PortRow {
        PortRow {
            protocol: "Tcp".into(),
            local_address: "127.0.0.1".into(),
            local_port: 8080,
            process_id: 6220,
            process_name: "chrome".into(),
            process_path: Some(r"C:\Program Files\Google\Chrome\chrome.exe".into()),
        }
    }

    #[test]
    fn endpoint_brackets_ipv6_addresses() {
        let mut r = row();
        assert_eq!(r.local_endpoint(), "127.0.0.1:8080");
        r.local_address = "::".into();
        assert_eq!(r.local_endpoint(), "[::]:8080");
    }

    #[test]
    fn query_matches_port_pid_process_protocol_and_address() {
        let r = row();
        assert!(r.matches_query(""));
        assert!(r.matches_query("8080"));
        assert!(r.matches_query("80"));
        assert!(r.matches_query("6220"));
        assert!(r.matches_query("Chrome"));
        assert!(r.matches_query("tcp"));
        assert!(r.matches_query("127.0.0.1"));
        assert!(!r.matches_query("443"));
        assert!(!r.matches_query("firefox"));
    }

    #[test]
    fn visible_filters_rows() {
        let mut other = row();
        other.local_port = 443;
        other.process_name = "steam".into();
        let state = PortLookupState {
            rows: vec![row(), other],
            query: "443".into(),
            ..Default::default()
        };
        let visible = state.visible();
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].process_name, "steam");
    }
}
