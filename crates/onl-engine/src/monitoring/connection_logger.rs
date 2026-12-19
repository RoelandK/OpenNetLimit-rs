use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use std::collections::VecDeque;
use serde::{Deserialize, Serialize};

pub const MAX_ENTRIES: usize = 10_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionLogEntry {
    #[serde(default = "crate::monitoring::connection_logger::utc_now_default")]
    pub timestamp: DateTime<Utc>,
    pub process_id: u32,
    #[serde(default)]
    pub process_name: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub local_endpoint: String,
    #[serde(default)]
    pub remote_endpoint: String,
    #[serde(default)]
    pub rule_name: Option<String>,
}

impl Default for ConnectionLogEntry {
    fn default() -> Self {
        Self {
            timestamp: Utc::now(),
            process_id: 0,
            process_name: String::new(),
            action: String::new(),
            protocol: String::new(),
            local_endpoint: String::new(),
            remote_endpoint: String::new(),
            rule_name: None,
        }
    }
}

fn utc_now_default() -> DateTime<Utc> {
    Utc::now()
}

/// Recent connection decisions (allow/block/limit) shown in the UI and served over the API.
pub struct ConnectionLogger {
    entries: Mutex<VecDeque<ConnectionLogEntry>>,
}

impl Default for ConnectionLogger {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnectionLogger {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(VecDeque::new()),
        }
    }

    pub fn log(&self, entry: ConnectionLogEntry) {
        let mut entries = self.entries.lock();
        entries.push_back(entry);
        while entries.len() > MAX_ENTRIES {
            entries.pop_front();
        }
    }

    pub fn get_recent(&self, max_count: usize) -> Vec<ConnectionLogEntry> {
        let entries = self.entries.lock();
        let start = entries.len().saturating_sub(max_count);
        entries.iter().skip(start).cloned().collect()
    }

    pub fn count(&self) -> usize {
        self.entries.lock().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_recent_entries_in_order() {
        let logger = ConnectionLogger::new();
        for i in 0..5u32 {
            logger.log(ConnectionLogEntry {
                process_id: i,
                remote_endpoint: format!("1.2.3.4:{i}"),
                ..Default::default()
            });
        }
        assert_eq!(logger.count(), 5);
        let recent = logger.get_recent(3);
        assert_eq!(recent.len(), 3);
        assert_eq!(recent[0].process_id, 2);
        assert_eq!(recent[2].process_id, 4);
        assert_eq!(logger.get_recent(100).len(), 5);
    }

    #[test]
    fn caps_at_max_entries() {
        let logger = ConnectionLogger::new();
        for i in 0..(MAX_ENTRIES + 5) {
            logger.log(ConnectionLogEntry { process_id: i as u32, ..Default::default() });
        }
        assert_eq!(logger.count(), MAX_ENTRIES);
        let recent = logger.get_recent(1);
        assert_eq!(recent[0].process_id, (MAX_ENTRIES + 4) as u32);
    }
}
