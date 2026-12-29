//! Advanced mode URL log state: persisted URLs/hostnames and the logging toggle.

use onl_core::models::{UrlLogEntry, UrlLogStatus};

#[derive(Clone, Debug, Default)]
pub struct UrlLogState {
    pub enabled: bool,
    pub entries: Vec<UrlLogEntry>,
    pub loaded: bool,
    pub loading: bool,
    pub pending: bool,
    pub req_id: u64,
    pub error: Option<String>,
    pub message: Option<(String, bool)>,
    pub search_text: String,
}

impl UrlLogState {
    pub fn visible(&self) -> Vec<&UrlLogEntry> {
        let needle = self.search_text.trim().to_lowercase();
        self.entries
            .iter()
            .filter(|entry| {
                needle.is_empty()
                    || entry.url.to_lowercase().contains(&needle)
                    || entry.host.to_lowercase().contains(&needle)
                    || entry.process_name.to_lowercase().contains(&needle)
                    || entry.remote_endpoint.to_lowercase().contains(&needle)
                    || entry.local_endpoint.to_lowercase().contains(&needle)
            })
            .collect()
    }

    pub fn apply_status(&mut self, status: UrlLogStatus) {
        self.enabled = status.enabled;
        self.entries = status.entries;
        self.loaded = true;
        self.loading = false;
        self.pending = false;
        self.error = None;
    }

    pub fn reset(&mut self) {
        self.enabled = false;
        self.entries.clear();
        self.loaded = false;
        self.loading = false;
        self.pending = false;
        self.error = None;
        self.message = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(url: &str, process: &str) -> UrlLogEntry {
        UrlLogEntry {
            url: url.into(),
            host: "example.com".into(),
            process_name: process.into(),
            ..Default::default()
        }
    }

    #[test]
    fn visible_filters_by_url_host_process_or_endpoint() {
        let state = UrlLogState {
            entries: vec![entry("http://example.com/a", "browser"), entry("https://other.test/", "updater")],
            ..Default::default()
        };
        assert_eq!(state.visible().len(), 2);
        let state = UrlLogState {
            search_text: "UPDATER".into(),
            ..state
        };
        assert_eq!(state.visible().len(), 1);
        assert_eq!(state.visible()[0].url, "https://other.test/");
    }

    #[test]
    fn apply_status_updates_toggle_rows_and_flags() {
        let mut state = UrlLogState {
            loading: true,
            pending: true,
            ..Default::default()
        };
        state.apply_status(UrlLogStatus {
            enabled: true,
            entries: vec![entry("https://example.com/", "browser")],
        });
        assert!(state.enabled);
        assert!(state.loaded);
        assert!(!state.loading);
        assert!(!state.pending);
        assert_eq!(state.entries.len(), 1);
        state.reset();
        assert!(!state.enabled);
        assert!(state.entries.is_empty());
        assert!(!state.loaded);
    }
}
