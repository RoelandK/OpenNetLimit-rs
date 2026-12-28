//! Host history view state for the Connection log tab: hosts grouped with each app's share.

use onl_core::models::HostUsageEntry;
use std::collections::HashSet;

#[derive(Clone, Debug, Default)]
pub struct HostHistoryState {
    pub rows: Vec<HostUsageEntry>,
    pub expanded: HashSet<String>,
    pub search_text: String,
    pub loaded: bool,
    pub loading: bool,
    pub error: Option<String>,
}

impl HostHistoryState {
    pub fn visible(&self) -> Vec<&HostUsageEntry> {
        let needle = self.search_text.trim().to_lowercase();
        self.rows
            .iter()
            .filter(|entry| {
                needle.is_empty()
                    || entry.host.to_lowercase().contains(&needle)
                    || entry
                        .ip_name
                        .as_deref()
                        .is_some_and(|name| name.to_lowercase().contains(&needle))
                    || entry
                        .apps
                        .iter()
                        .any(|app| app.process_name.to_lowercase().contains(&needle))
            })
            .collect()
    }

    pub fn reset(&mut self) {
        self.rows.clear();
        self.expanded.clear();
        self.loaded = false;
        self.loading = false;
        self.error = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use onl_core::models::HostAppUsage;

    fn host(name: &str, app: &str, down: i64) -> HostUsageEntry {
        HostUsageEntry {
            host: name.into(),
            ip_name: None,
            bytes_received: down,
            bytes_sent: down / 2,
            connections: 2,
            first_seen: Utc::now(),
            last_seen: Utc::now(),
            apps: vec![HostAppUsage {
                process_name: app.into(),
                bytes_received: down,
                bytes_sent: down / 2,
                connections: 2,
                last_seen: Utc::now(),
            }],
        }
    }

    #[test]
    fn filter_matches_host_or_any_app() {
        let mut state = HostHistoryState {
            rows: vec![host("cdn.steamstatic.com", "steam", 5000), host("192.0.2.10", "telemetry", 100)],
            ..Default::default()
        };
        assert_eq!(state.visible().len(), 2);
        state.search_text = "STEAM".into();
        let visible = state.visible();
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].host, "cdn.steamstatic.com");
        state.search_text = "telemetry".into();
        assert_eq!(state.visible()[0].host, "192.0.2.10");
        state.search_text = "192.0.2".into();
        assert_eq!(state.visible()[0].host, "192.0.2.10");
        state.rows[1].ip_name = Some("Home server".into());
        state.search_text = "home".into();
        assert_eq!(state.visible().len(), 1);
        assert_eq!(state.visible()[0].host, "192.0.2.10");
        state.search_text = "firefox".into();
        assert!(state.visible().is_empty());
    }

    #[test]
    fn reset_clears_rows_and_expansion() {
        let mut state = HostHistoryState {
            rows: vec![host("example.com", "browser", 10)],
            expanded: HashSet::from(["example.com".to_string()]),
            loaded: true,
            error: Some("old".into()),
            ..Default::default()
        };
        state.reset();
        assert!(state.rows.is_empty());
        assert!(state.expanded.is_empty());
        assert!(!state.loaded);
        assert_eq!(state.error, None);
    }
}
