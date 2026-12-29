//! Connection log tab state and row formatting, ported from
//! `ViewModels/ConnectionLogViewModel.cs` (OpenNetLimit 1.3.1).

use crate::localization::{format as tr, text, Lang};
use chrono::{DateTime, Local, Utc};
use serde::{Deserialize, Serialize};

/// The most rows shown; older rows stay with the service, and a later refresh shows them again.
pub const MAX_DISPLAY_ENTRIES: usize = 200;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ConnectionLogView {
    #[default]
    Events,
    Hosts,
    Urls,
}

impl ConnectionLogView {
    pub const ALL: [ConnectionLogView; 3] = [
        ConnectionLogView::Events,
        ConnectionLogView::Hosts,
        ConnectionLogView::Urls,
    ];

    pub fn label_key(self) -> &'static str {
        match self {
            ConnectionLogView::Events => "ConnLog_ViewEvents",
            ConnectionLogView::Hosts => "ConnLog_ViewHosts",
            ConnectionLogView::Urls => "ConnLog_ViewUrls",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ConnectionLogActionFilter {
    #[default]
    All,
    Blocked,
    Waiting,
}

impl ConnectionLogActionFilter {
    pub const ALL: [ConnectionLogActionFilter; 3] = [
        ConnectionLogActionFilter::All,
        ConnectionLogActionFilter::Blocked,
        ConnectionLogActionFilter::Waiting,
    ];

    pub fn label_key(self) -> &'static str {
        match self {
            ConnectionLogActionFilter::All => "ConnLog_FilterAll",
            ConnectionLogActionFilter::Blocked => "ConnLog_FilterBlocked",
            ConnectionLogActionFilter::Waiting => "ConnLog_FilterWaiting",
        }
    }
}

/// One `CONNECTION_LOG` entry as the service sends it. `sequence` and `remote_domain` are
/// optional so entries from the current Rust service (which has neither yet) and entries from a
/// newer service both read cleanly.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ConnectionLogEntry {
    pub sequence: i64,
    pub timestamp: DateTime<Utc>,
    pub process_id: u32,
    pub process_name: String,
    pub action: String,
    pub protocol: String,
    pub local_endpoint: String,
    pub remote_endpoint: String,
    pub remote_domain: Option<String>,
    pub remote_ip_name: Option<String>,
    pub rule_name: Option<String>,
}

impl Default for ConnectionLogEntry {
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

/// A display row: one connection with its strings already defaulted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionLogRow {
    pub sequence: i64,
    pub timestamp_utc: DateTime<Utc>,
    pub process_id: u32,
    pub process_name: String,
    pub action: String,
    pub protocol: String,
    pub local_endpoint: String,
    pub remote_endpoint: String,
    pub remote_domain: Option<String>,
    pub remote_ip_name: Option<String>,
    pub rule_name: String,
}

impl ConnectionLogRow {
    pub fn from_entry(entry: ConnectionLogEntry) -> Self {
        Self {
            sequence: entry.sequence,
            timestamp_utc: entry.timestamp,
            process_id: entry.process_id,
            process_name: entry.process_name,
            action: entry.action,
            protocol: entry.protocol,
            local_endpoint: entry.local_endpoint,
            remote_endpoint: entry.remote_endpoint,
            remote_domain: entry.remote_domain,
            remote_ip_name: entry.remote_ip_name,
            rule_name: entry.rule_name.unwrap_or_default(),
        }
    }

    /// The time as the connection log shows it: local time, to the second.
    pub fn timestamp_display(&self) -> String {
        self.timestamp_utc.with_timezone(&Local).format("%H:%M:%S").to_string()
    }

    pub fn is_blocked(&self) -> bool {
        self.action.eq_ignore_ascii_case("Blocked")
    }

    pub fn is_waiting(&self) -> bool {
        self.action.eq_ignore_ascii_case("Waiting")
    }

    pub fn action_display(&self, lang: Lang) -> String {
        match self.action.to_ascii_lowercase().as_str() {
            "blocked" => text(lang, "ConnLog_ActionBlocked"),
            "waiting" => text(lang, "ConnLog_ActionWaiting"),
            "established" => text(lang, "ConnLog_ActionEstablished"),
            _ => self.action.clone(),
        }
    }

    /// The service names Ask mode in English, as it does the actions.
    pub fn rule_display(&self, lang: Lang) -> String {
        if self.rule_name == "Ask mode" {
            text(lang, "ConnLog_RuleAskMode")
        } else {
            self.rule_name.clone()
        }
    }

    pub fn remote_display(&self) -> String {
        if let Some(name) = self.remote_ip_name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
            return format!("{name} ({})", self.remote_endpoint);
        }
        match self.remote_domain.as_deref().map(str::trim).filter(|d| !d.is_empty()) {
            Some(domain) => format!("{domain} ({})", self.remote_endpoint),
            None => self.remote_endpoint.clone(),
        }
    }

    /// One tab-separated line for the clipboard, with tabs and newlines in fields turned into
    /// spaces so a crafted name can't break the columns.
    pub fn format_tsv_line(&self) -> String {
        let time = self
            .timestamp_utc
            .with_timezone(&Local)
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        [
            sanitize_tsv(&time),
            sanitize_tsv(&self.process_name),
            sanitize_tsv(&self.action),
            sanitize_tsv(&self.protocol),
            sanitize_tsv(&self.remote_display()),
            sanitize_tsv(&self.rule_name),
        ]
        .join("\t")
    }
}

fn sanitize_tsv(value: &str) -> String {
    if !value.chars().any(|c| matches!(c, '\t' | '\r' | '\n')) {
        return value.to_string();
    }
    value
        .replace("\r\n", " ")
        .replace(['\r', '\n', '\t'], " ")
}

/// Whether a row shows under the chosen action filter and search text. The search matches the
/// app, remote address or domain, rule (as shown and as the service names it), protocol and
/// action (as shown and as the service names it), ignoring case.
pub fn matches_filter(row: &ConnectionLogRow, action_filter: ConnectionLogActionFilter, search_text: &str, lang: Lang) -> bool {
    match action_filter {
        ConnectionLogActionFilter::All => {}
        ConnectionLogActionFilter::Blocked if !row.is_blocked() => return false,
        ConnectionLogActionFilter::Waiting if !row.is_waiting() => return false,
        _ => {}
    }
    let needle = search_text.trim().to_lowercase();
    if needle.is_empty() {
        return true;
    }
    let haystacks = [
        row.process_name.clone(),
        row.remote_endpoint.clone(),
        row.remote_domain.clone().unwrap_or_default(),
        row.remote_ip_name.clone().unwrap_or_default(),
        row.rule_name.clone(),
        row.rule_display(lang),
        row.protocol.clone(),
        row.action.clone(),
        row.action_display(lang),
    ];
    haystacks.iter().any(|value| value.to_lowercase().contains(&needle))
}

#[derive(Clone, Debug, Default)]
pub struct ConnectionLogState {
    pub entries: Vec<ConnectionLogRow>,
    pub action_filter: ConnectionLogActionFilter,
    pub search_text: String,
    cleared_through_sequence: i64,
    cleared_through_utc: Option<DateTime<Utc>>,
    highest_seen_sequence: i64,
    loaded: bool,
    pub status_message: Option<String>,
    pub status_message_is_error: bool,
}

impl ConnectionLogState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn loaded(&self) -> bool {
        self.loaded
    }

    pub fn visible(&self, lang: Lang) -> Vec<&ConnectionLogRow> {
        self.entries
            .iter()
            .filter(|row| matches_filter(row, self.action_filter, &self.search_text, lang))
            .collect()
    }

    pub fn has_visible_entries(&self, lang: Lang) -> bool {
        self.entries
            .iter()
            .any(|row| matches_filter(row, self.action_filter, &self.search_text, lang))
    }

    pub fn can_copy(&self, lang: Lang) -> bool {
        self.has_visible_entries(lang)
    }

    pub fn can_clear(&self) -> bool {
        !self.entries.is_empty()
    }

    /// Parses a `CONNECTION_LOG` reply (oldest first from the service) and shows it newest first.
    /// Returns false when the reply isn't a JSON list, leaving what's shown as it was.
    pub fn load_from_reply(&mut self, reply: &str) -> bool {
        match serde_json::from_str::<Vec<ConnectionLogEntry>>(reply) {
            Ok(raw) => {
                self.load_entries(raw);
                true
            }
            Err(_) => false,
        }
    }

    pub fn load_entries(&mut self, raw: Vec<ConnectionLogEntry>) {
        let mut rows: Vec<ConnectionLogRow> = Vec::with_capacity(raw.len());
        for dto in raw.into_iter().rev() {
            let sequence = dto.sequence;
            let timestamp = dto.timestamp;
            if sequence > self.highest_seen_sequence {
                self.highest_seen_sequence = sequence;
            }
            if sequence > 0 {
                if sequence <= self.cleared_through_sequence {
                    continue;
                }
            } else if let Some(cleared) = self.cleared_through_utc {
                if timestamp <= cleared {
                    continue;
                }
            }
            rows.push(ConnectionLogRow::from_entry(dto));
        }
        self.loaded = true;
        self.entries = rows;
        if self.entries.len() > MAX_DISPLAY_ENTRIES {
            self.entries.truncate(MAX_DISPLAY_ENTRIES);
        }
    }

    /// Empties this list only. The service keeps its own log; what was cleared stays hidden on
    /// later refreshes until something newer arrives.
    pub fn clear(&mut self) {
        if self.highest_seen_sequence > 0 {
            self.cleared_through_sequence = self.cleared_through_sequence.max(self.highest_seen_sequence);
            self.cleared_through_utc = None;
        } else if !self.entries.is_empty() {
            let max_ts = self.entries.iter().map(|r| r.timestamp_utc).max().unwrap_or_else(Utc::now);
            self.cleared_through_utc = Some(max_ts);
        } else {
            self.cleared_through_utc = Some(Utc::now());
        }
        self.entries.clear();
        self.status_message = None;
        self.status_message_is_error = false;
    }

    pub fn reset(&mut self) {
        self.loaded = false;
        self.cleared_through_sequence = 0;
        self.cleared_through_utc = None;
        self.highest_seen_sequence = 0;
        self.entries.clear();
        self.status_message = None;
        self.status_message_is_error = false;
    }

    /// Clipboard text: selected rows when any are selected, otherwise every row showing now.
    pub fn build_copy_text(&self, selected: Option<&[ConnectionLogRow]>, lang: Lang) -> String {
        let rows: Vec<&ConnectionLogRow> = match selected {
            Some(rows) if !rows.is_empty() => rows.iter().collect(),
            _ => self.visible(lang),
        };
        if rows.is_empty() {
            return String::new();
        }
        let mut out = String::from("Time\tProcess\tAction\tProtocol\tRemote\tRule\n");
        for row in rows {
            out.push_str(&row.format_tsv_line());
            out.push('\n');
        }
        out
    }

    pub fn report_copied(&mut self, lang: Lang, count: usize) {
        self.status_message_is_error = false;
        self.status_message = Some(if count == 1 {
            text(lang, "ConnLog_CopiedOne")
        } else {
            tr(lang, "ConnLog_Copied", &[&count.to_string()])
        });
    }

    pub fn report_copy_failed(&mut self, lang: Lang, error: &str) {
        self.status_message_is_error = true;
        self.status_message = Some(tr(lang, "ConnLog_CopyFailed", &[error]));
    }

    /// Why no rows show: no service, nothing seen yet, or nothing that fits the filter. None
    /// while rows show or the first ones are on their way.
    pub fn empty_message(&self, lang: Lang, connected: bool) -> Option<String> {
        if self.has_visible_entries(lang) {
            return None;
        }
        if !connected {
            return Some(text(lang, "Empty_NotConnected"));
        }
        if !self.entries.is_empty() {
            return Some(text(lang, "ConnLog_Empty"));
        }
        if self.loaded {
            return Some(text(lang, "ConnLog_EmptyYet"));
        }
        None
    }

    pub fn is_loading(&self, lang: Lang, connected: bool) -> bool {
        self.entries.is_empty() && self.empty_message(lang, connected).is_none()
    }
}

/// The sample rows the demo backend and docs screenshot show, newest first, matching the
/// upstream marketing fixture. Timestamps are relative to `now`.
pub fn demo_rows(now: DateTime<Utc>) -> Vec<ConnectionLogRow> {
    vec![
        ConnectionLogRow::from_entry(ConnectionLogEntry {
            sequence: 3,
            timestamp: now - chrono::Duration::seconds(4),
            process_id: 4120,
            process_name: "telemetry-agent".into(),
            action: "Blocked".into(),
            protocol: "TCP".into(),
            local_endpoint: "192.168.1.24:54812".into(),
            remote_endpoint: "203.0.113.42:443".into(),
            remote_domain: Some("metrics.example.net".into()),
            remote_ip_name: None,
            rule_name: Some("Block telemetry".into()),
        }),
        ConnectionLogRow::from_entry(ConnectionLogEntry {
            sequence: 2,
            timestamp: now - chrono::Duration::seconds(18),
            process_id: 8840,
            process_name: "updater".into(),
            action: "Waiting".into(),
            protocol: "TCP".into(),
            local_endpoint: "192.168.1.24:54790".into(),
            remote_endpoint: "198.51.100.17:443".into(),
            remote_domain: Some("updates.example.org".into()),
            remote_ip_name: None,
            rule_name: Some("Ask mode".into()),
        }),
        ConnectionLogRow::from_entry(ConnectionLogEntry {
            sequence: 1,
            timestamp: now - chrono::Duration::seconds(35),
            process_id: 3204,
            process_name: "steam".into(),
            action: "Established".into(),
            protocol: "TCP".into(),
            local_endpoint: "192.168.1.24:54601".into(),
            remote_endpoint: "192.0.2.88:443".into(),
            remote_domain: Some("cdn.steamstatic.com".into()),
            remote_ip_name: None,
            rule_name: None,
        }),
    ]
}

/// The demo backend's `CONNECTION_LOG` answer: oldest first, as the service sends it.
pub fn demo_entries(now: DateTime<Utc>) -> Vec<ConnectionLogEntry> {
    demo_rows(now)
        .into_iter()
        .rev()
        .map(|row| ConnectionLogEntry {
            sequence: row.sequence,
            timestamp: row.timestamp_utc,
            process_id: row.process_id,
            process_name: row.process_name,
            action: row.action,
            protocol: row.protocol,
            local_endpoint: row.local_endpoint,
            remote_endpoint: row.remote_endpoint,
            remote_domain: row.remote_domain,
            remote_ip_name: row.remote_ip_name,
            rule_name: if row.rule_name.is_empty() { None } else { Some(row.rule_name) },
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn sample_json(base: DateTime<Utc>) -> String {
        serde_json::json!([
            {
                "sequence": 1, "timestamp": base - chrono::Duration::seconds(30), "processId": 100,
                "processName": "steam", "action": "Established", "protocol": "TCP",
                "localEndpoint": "192.168.1.10:50001", "remoteEndpoint": "192.0.2.10:443",
                "remoteDomain": "cdn.steamstatic.com", "ruleName": null
            },
            {
                "sequence": 2, "timestamp": base - chrono::Duration::seconds(20), "processId": 200,
                "processName": "updater", "action": "Waiting", "protocol": "TCP",
                "localEndpoint": "192.168.1.10:50002", "remoteEndpoint": "198.51.100.5:443",
                "remoteDomain": "updates.example.org", "ruleName": "Ask mode"
            },
            {
                "sequence": 3, "timestamp": base - chrono::Duration::seconds(10), "processId": 300,
                "processName": "telemetry", "action": "Blocked", "protocol": "UDP",
                "localEndpoint": "192.168.1.10:50003", "remoteEndpoint": "203.0.113.9:443",
                "remoteDomain": "metrics.example.net", "ruleName": "Block telemetry"
            }
        ])
        .to_string()
    }

    fn base() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 21, 18, 0, 0).unwrap()
    }

    #[test]
    fn load_orders_newest_first_and_filters_by_action_and_search() {
        let mut state = ConnectionLogState::new();
        assert!(state.load_from_reply(&sample_json(base())));
        assert_eq!(state.entries.len(), 3);
        assert_eq!(state.entries[0].process_name, "telemetry");
        assert_eq!(state.entries[0].remote_display(), "metrics.example.net (203.0.113.9:443)");
        assert!(state.has_visible_entries(Lang::En));
        assert!(state.can_copy(Lang::En));
        assert!(state.can_clear());

        state.action_filter = ConnectionLogActionFilter::Blocked;
        let blocked = state.visible(Lang::En);
        assert_eq!(blocked.len(), 1);
        assert_eq!(blocked[0].process_name, "telemetry");

        state.action_filter = ConnectionLogActionFilter::Waiting;
        let waiting = state.visible(Lang::En);
        assert_eq!(waiting.len(), 1);
        assert_eq!(waiting[0].process_name, "updater");
        assert_eq!(waiting[0].rule_name, "Ask mode");

        state.action_filter = ConnectionLogActionFilter::All;
        state.search_text = "steamstatic".into();
        let searched = state.visible(Lang::En);
        assert_eq!(searched.len(), 1);
        assert_eq!(searched[0].process_name, "steam");

        state.search_text = "no-such-host".into();
        assert!(!state.has_visible_entries(Lang::En));
        assert!(!state.can_copy(Lang::En));
        assert_eq!(state.empty_message(Lang::En, true), Some(text(Lang::En, "ConnLog_Empty")));
    }

    #[test]
    fn ask_mode_rule_shows_in_chosen_language_and_is_found_by_search() {
        let mut state = ConnectionLogState::new();
        state.load_from_reply(&sample_json(base()));
        let waiting = state.entries.iter().find(|r| r.process_name == "updater").unwrap();
        assert_eq!(waiting.rule_display(Lang::Zh), "询问模式");
        assert_eq!(waiting.rule_display(Lang::Es), "Modo de pregunta");
        assert_eq!(waiting.action_display(Lang::Zh), "等待中");
        let blocked = state.entries.iter().find(|r| r.process_name == "telemetry").unwrap();
        assert_eq!(blocked.rule_display(Lang::Zh), "Block telemetry");

        state.search_text = "询问".into();
        let found = state.visible(Lang::Zh);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].process_name, "updater");
    }

    #[test]
    fn clear_uses_monotonic_sequence_and_hides_cleared_rows() {
        let mut state = ConnectionLogState::new();
        state.load_from_reply(&sample_json(base()));
        state.clear();
        assert!(state.entries.is_empty());
        assert!(state.load_from_reply(&sample_json(base())));
        assert!(state.entries.is_empty(), "cleared rows stay hidden on refresh");

        let with_new = serde_json::json!([
            {
                "sequence": 3, "timestamp": base() - chrono::Duration::seconds(10), "processId": 300,
                "processName": "telemetry", "action": "Blocked", "protocol": "UDP",
                "localEndpoint": "192.168.1.10:50003", "remoteEndpoint": "203.0.113.9:443",
                "remoteDomain": "metrics.example.net", "ruleName": "Block telemetry"
            },
            {
                "sequence": 4, "timestamp": base() - chrono::Duration::seconds(10), "processId": 400,
                "processName": "curl", "action": "Blocked", "protocol": "TCP",
                "localEndpoint": "192.168.1.10:50004", "remoteEndpoint": "198.51.100.99:80",
                "remoteDomain": null, "ruleName": "Block curl"
            }
        ])
        .to_string();
        assert!(state.load_from_reply(&with_new));
        assert_eq!(state.entries.len(), 1);
        assert_eq!(state.entries[0].process_name, "curl");
    }

    #[test]
    fn clear_without_sequences_uses_timestamp_watermark() {
        let mut state = ConnectionLogState::new();
        let ts = base() - chrono::Duration::seconds(10);
        state.load_entries(vec![
            ConnectionLogEntry { timestamp: ts, process_name: "a".into(), ..Default::default() },
            ConnectionLogEntry { timestamp: ts, process_name: "b".into(), ..Default::default() },
        ]);
        state.clear();
        assert!(state.load_from_reply(&serde_json::json!([
            {"timestamp": ts, "processName": "a"}
        ]).to_string()));
        assert!(state.entries.is_empty());
        // Newer timestamp still appears.
        assert!(state.load_from_reply(&serde_json::json!([
            {"timestamp": ts + chrono::Duration::seconds(1), "processName": "new"}
        ]).to_string()));
        assert_eq!(state.entries.len(), 1);
        assert_eq!(state.entries[0].process_name, "new");
    }

    #[test]
    fn reset_forgets_watermarks_and_entries() {
        let mut state = ConnectionLogState::new();
        state.load_from_reply(&sample_json(base()));
        state.clear();
        state.reset();
        assert!(!state.loaded());
        assert!(state.empty_message(Lang::En, true).is_none());
        assert!(state.is_loading(Lang::En, true));
        state.load_from_reply(&sample_json(base()));
        assert_eq!(state.entries.len(), 3);
    }

    #[test]
    fn copy_text_has_header_and_sanitizes_tabs_and_newlines() {
        let mut state = ConnectionLogState::new();
        let json = serde_json::json!([{
            "sequence": 1, "timestamp": base(), "processId": 300, "processName": "telemetry",
            "action": "Blocked", "protocol": "UDP", "localEndpoint": "192.168.1.10:50003",
            "remoteEndpoint": "203.0.113.9:443", "remoteDomain": "metrics.example.net",
            "ruleName": "Block\tmulti\r\nline"
        }])
        .to_string();
        state.load_from_reply(&json);
        let text = state.build_copy_text(None, Lang::En);
        let lines: Vec<&str> = text.lines().filter(|l| !l.is_empty()).collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], "Time\tProcess\tAction\tProtocol\tRemote\tRule");
        let columns: Vec<&str> = lines[1].split('\t').collect();
        assert_eq!(columns.len(), 6);
        assert_eq!(columns[1], "telemetry");
        assert_eq!(columns[2], "Blocked");
        assert_eq!(columns[4], "metrics.example.net (203.0.113.9:443)");
        assert_eq!(columns[5], "Block multi line");

        // Selected rows win over visible rows.
        let selected = vec![state.entries[0].clone()];
        let selected_text = state.build_copy_text(Some(&selected), Lang::En);
        assert_eq!(selected_text.lines().count(), 2);
        assert!(selected_text.contains("\ttelemetry\t"));
    }

    #[test]
    fn empty_messages_cover_disconnected_filtered_and_first_load() {
        let mut state = ConnectionLogState::new();
        assert_eq!(state.empty_message(Lang::En, false), Some(text(Lang::En, "Empty_NotConnected")));
        assert_eq!(state.empty_message(Lang::En, true), None);
        state.loaded = true;
        assert_eq!(state.empty_message(Lang::En, true), Some(text(Lang::En, "ConnLog_EmptyYet")));
        state.load_from_reply(&sample_json(base()));
        state.search_text = "missing".into();
        assert_eq!(state.empty_message(Lang::En, true), Some(text(Lang::En, "ConnLog_Empty")));
    }

    #[test]
    fn copy_reporting_words_success_and_failure() {
        let mut state = ConnectionLogState::new();
        state.report_copied(Lang::En, 1);
        assert!(!state.status_message_is_error);
        assert_eq!(state.status_message.as_deref(), Some("Copied 1 entry to the clipboard."));
        state.report_copied(Lang::Es, 4);
        assert!(state.status_message.as_deref().unwrap().contains("4"));
        state.report_copy_failed(Lang::En, "busy");
        assert!(state.status_message_is_error);
        assert_eq!(state.status_message.as_deref(), Some("Couldn't copy to the clipboard: busy"));
    }

    #[test]
    fn demo_data_has_blocked_waiting_and_established_rows_newest_first() {
        let rows = demo_rows(base());
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].process_name, "telemetry-agent");
        assert!(rows[0].is_blocked());
        assert_eq!(rows[0].remote_display(), "metrics.example.net (203.0.113.42:443)");
        assert_eq!(rows[1].process_name, "updater");
        assert!(rows[1].is_waiting());
        assert_eq!(rows[1].rule_display(Lang::En), "Ask mode");
        assert_eq!(rows[2].process_name, "steam");
        assert_eq!(rows[2].action_display(Lang::En), "Connected");

        let entries = demo_entries(base());
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].process_name, "steam");
        assert_eq!(entries[2].process_name, "telemetry-agent");
        let mut state = ConnectionLogState::new();
        state.load_entries(entries);
        assert_eq!(state.entries, rows);
        assert!(state.entries[0].timestamp_utc > state.entries[2].timestamp_utc);
    }

    #[test]
    fn saved_ip_name_replaces_the_domain_in_display_copy_and_search() {
        let entry: ConnectionLogEntry = serde_json::from_str(
            r#"{"sequence":1,"timestamp":"2026-12-21T18:00:00Z","processName":"browser","action":"Established","protocol":"TCP","localEndpoint":"192.168.1.10:50000","remoteEndpoint":"192.0.2.10:443","remoteDomain":"cdn.example.com","remoteIpName":"Home server"}"#,
        )
        .unwrap();
        let row = ConnectionLogRow::from_entry(entry);
        assert_eq!(row.remote_display(), "Home server (192.0.2.10:443)");
        assert!(matches_filter(&row, ConnectionLogActionFilter::All, "home server", Lang::En));
        assert!(matches_filter(&row, ConnectionLogActionFilter::All, "192.0.2.10", Lang::En));
        assert!(row.format_tsv_line().contains("Home server (192.0.2.10:443)"));
    }
}
