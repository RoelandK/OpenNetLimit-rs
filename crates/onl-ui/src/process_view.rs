//! Rows and pure helpers for the Real-time tab: process rows, inline limit boxes, open
//! connections, filtering, ordering, the whole-PC limit card and the tray tooltip.

use crate::localization::{format as tr, text, Lang};
use crate::process_pins::ProcessPins;
use crate::speed::{self, RateDisplayUnit};
use chrono::{DateTime, Utc};
use onl_core::ipc::DiagnosticInfo;
use onl_core::models::{
    AskPrompt, BandwidthRule, OpenConnection, ProcessTrafficInfo, TrafficPriority, WholePcLimit,
};
use std::collections::HashMap;
use std::time::Duration;

/// The process Windows runs shared services in. Rules reach it only through a service.
pub fn is_service_host(process_name: &str) -> bool {
    let normalized = onl_core::normalize_process_name(Some(process_name)).unwrap_or_default();
    normalized.eq_ignore_ascii_case(onl_core::models::BandwidthRule::SERVICE_HOST_NAME)
}

/// The name, followed by the services a svchost runs, since every svchost looks the same otherwise.
pub fn display_name(process_name: &str, services: &[String]) -> String {
    if is_service_host(process_name) && !services.is_empty() {
        format!("{process_name} ({})", services.join(", "))
    } else {
        process_name.to_string()
    }
}

/// The name a row shows: the service list for svchost, else the program's own Windows file
/// description when it says more than the process name, else the process name.
pub fn app_display_label(process_name: &str, services: &[String], description: Option<&str>) -> String {
    if is_service_host(process_name) && !services.is_empty() {
        return format!("{process_name} ({})", services.join(", "));
    }
    match description.map(str::trim).filter(|d| !d.is_empty()) {
        Some(desc) => desc.to_string(),
        None => process_name.to_string(),
    }
}

/// Whether a row should be folded into its app's single row. Programs whose processes share one
/// limit are grouped by process name; service hosts, protected processes, host programs (Java,
/// Python, Node.js, ...) and processes under a rule that gives each process the whole limit keep
/// rows of their own.
pub fn row_is_groupable(row: &ProcessRow, rules: &[BandwidthRule]) -> bool {
    if row.is_protected || is_service_host(&row.process_name) {
        return false;
    }
    if is_host_program(&row.process_name, row.process_path.as_deref()) {
        return false;
    }
    !rules.iter().any(|rule| {
        rule.limit_each_process && rule.matches_process(&row.process_name, row.process_path.as_deref())
    })
}

/// One displayed row of the Applications list: either a single process or an app grouping
/// several of its processes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppGroup {
    pub key: String,
    /// Indices into the row list, in display order.
    pub rows: Vec<usize>,
}

impl AppGroup {
    pub fn is_multi(&self) -> bool {
        self.rows.len() > 1
    }
}

/// Folds the visible rows into one entry per app (grouped by process name, preserving the order
/// the first process of each app appears in). Rows that must stay separate keep their own entry.
pub fn group_visible_rows(rows: &[ProcessRow], visible: &[usize], rules: &[BandwidthRule]) -> Vec<AppGroup> {
    let mut groups: Vec<AppGroup> = Vec::new();
    for &index in visible {
        let Some(row) = rows.get(index) else { continue };
        if !row_is_groupable(row, rules) {
            groups.push(AppGroup { key: format!("row:{}", row.pid), rows: vec![index] });
            continue;
        }
        let key = format!("app:{}", row.process_name.to_lowercase());
        if let Some(existing) = groups.iter_mut().find(|g| g.key == key) {
            existing.rows.push(index);
        } else {
            groups.push(AppGroup { key, rows: vec![index] });
        }
    }
    groups
}

/// Why no rule slows the process, or None when rules apply to it.
pub fn protected_reason(lang: Lang, process: &ProcessTrafficInfo) -> Option<String> {
    if !process.is_protected {
        return None;
    }
    if let Some(networking) = process.networking_services.as_ref().filter(|n| !n.is_empty()) {
        return Some(tr(lang, "Process_ProtectedNetworking", &[&networking.join(", ")]));
    }
    if is_service_host(&process.process_name) && process.services.as_ref().is_none_or(|s| s.is_empty()) {
        return Some(text(lang, "Process_ProtectedUnknown"));
    }
    Some(text(lang, "Process_ProtectedWindows"))
}

/// Why a row's own Block, limit and priority controls are off, or None when they work.
pub fn inline_hint(lang: Lang, process: &ProcessTrafficInfo, edit_hint: Option<&str>) -> Option<String> {
    if let Some(hint) = edit_hint {
        return Some(hint.to_string());
    }
    if let Some(reason) = protected_reason(lang, process) {
        return Some(reason);
    }
    if is_service_host(&process.process_name) {
        return Some(text(lang, "Inline_ServiceHost"));
    }
    None
}

/// The Limit column: the limit in force, or that rules leave the process alone.
pub fn limit_text(lang: Lang, process: &ProcessTrafficInfo) -> String {
    limit_text_unit(lang, process, RateDisplayUnit::BytesPerSecond)
}

pub fn limit_text_unit(lang: Lang, process: &ProcessTrafficInfo, unit: RateDisplayUnit) -> String {
    if process.is_protected {
        return text(lang, "Limit_Protected");
    }
    if process.is_blocked {
        return text(lang, "Limit_Blocked");
    }
    let mut parts: Vec<String> = Vec::new();
    if let Some(down) = process.download_limit_bytes_per_second.filter(|d| *d > 0) {
        parts.push(format!("↓{}", speed::format_rate(down, unit)));
    }
    if let Some(up) = process.upload_limit_bytes_per_second.filter(|u| *u > 0) {
        parts.push(format!("↑{}", speed::format_rate(up, unit)));
    }
    if parts.is_empty() {
        text(lang, "Limit_None")
    } else {
        parts.join(" ")
    }
}

/// Programs that do nothing of their own (Java, Python, Node.js, .NET, PowerShell, WebView2):
/// each process runs a different app, so each always gets the whole limit to itself and is never
/// folded into one app row.
pub fn is_host_program(process_name: &str, process_path: Option<&str>) -> bool {
    const NAMES: [&str; 9] = [
        "dotnet",
        "java",
        "javaw",
        "msedgewebview2",
        "node",
        "powershell",
        "pwsh",
        "python",
        "pythonw",
    ];
    let source = match process_path {
        Some(path) if !path.trim().is_empty() => {
            path.trim().trim_matches('"').rsplit(['\\', '/']).next().unwrap_or("")
        }
        _ => process_name,
    };
    let file = source.trim();
    let stem = file
        .rsplit_once('.')
        .filter(|(_, ext)| ext.eq_ignore_ascii_case("exe"))
        .map(|(stem, _)| stem)
        .unwrap_or(file)
        .to_ascii_lowercase();
    if NAMES.contains(&stem.as_str()) {
        return true;
    }
    // Python from the Microsoft Store runs as python3.12 (and free-threaded builds as python3.14t).
    if let Some(rest) = stem.strip_prefix("python").or_else(|| stem.strip_prefix("pythonw")) {
        let rest = rest.trim_end_matches('t');
        let mut parts = rest.split('.');
        let first = parts.next().unwrap_or("");
        if !first.is_empty()
            && first.bytes().all(|b| b.is_ascii_digit())
            && parts.all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            return true;
        }
    }
    false
}

/// Which other services a limit on `service` slows: every service in the same svchost shares it.
pub fn shared_note(lang: Lang, service: &str, services: &[String]) -> Option<String> {
    let others: Vec<&str> = services
        .iter()
        .filter(|s| !s.eq_ignore_ascii_case(service))
        .map(|s| s.as_str())
        .collect();
    match others.len() {
        0 => None,
        1 => Some(tr(lang, "SetLimit_SharedOne", &[service, others[0]])),
        _ => Some(tr(lang, "SetLimit_SharedMany", &[service, &others.join(", ")])),
    }
}

/// One row of the Real-time application list.
#[derive(Clone, Debug)]
pub struct ProcessRow {
    pub pid: u32,
    pub process_name: String,
    pub process_path: Option<String>,
    pub first_seen_at: DateTime<Utc>,
    pub services: Vec<String>,
    pub networking_services: Vec<String>,
    pub is_protected: bool,
    pub download_rate: i64,
    pub upload_rate: i64,
    pub total_down: i64,
    pub total_up: i64,
    pub down_limit: i64,
    pub up_limit: i64,
    pub is_blocked: bool,
    pub priority: TrafficPriority,
    pub active_connections: i32,
    pub last_traffic_at: DateTime<Utc>,
    /// The inline limit boxes' text, in KB/s (empty for no limit).
    pub down_limit_text: String,
    pub up_limit_text: String,
    /// The user is typing in the row's limit boxes; polls must not overwrite the text.
    pub is_editing_limit: bool,
    pub expanded: bool,
    pub connections: Vec<ConnectionRow>,
    pub connections_read_at: Option<DateTime<Utc>>,
    /// Temporary override shown until the service's snapshot catches up with a row change.
    pub held_until: Option<DateTime<Utc>>,
}

impl ProcessRow {
    pub fn from_info(info: &ProcessTrafficInfo) -> Self {
        let rate_active = info.current_download_bytes_per_second > 0 || info.current_upload_bytes_per_second > 0;
        let down_limit = info.download_limit_bytes_per_second.unwrap_or(0);
        let up_limit = info.upload_limit_bytes_per_second.unwrap_or(0);
        Self {
            pid: info.process_id,
            process_name: if info.process_name.is_empty() {
                format!("pid {}", info.process_id)
            } else {
                info.process_name.clone()
            },
            process_path: info.process_path.clone(),
            first_seen_at: info.first_seen_at,
            services: info.services.clone().unwrap_or_default(),
            networking_services: info.networking_services.clone().unwrap_or_default(),
            is_protected: info.is_protected,
            download_rate: info.current_download_bytes_per_second,
            upload_rate: info.current_upload_bytes_per_second,
            total_down: info.total_bytes_received,
            total_up: info.total_bytes_sent,
            down_limit,
            up_limit,
            is_blocked: info.is_blocked,
            priority: info.traffic_priority,
            active_connections: info.active_connection_count,
            last_traffic_at: if rate_active { Utc::now() } else { info.last_activity_at },
            down_limit_text: speed::limit_box_text(down_limit, RateDisplayUnit::BytesPerSecond),
            up_limit_text: speed::limit_box_text(up_limit, RateDisplayUnit::BytesPerSecond),
            is_editing_limit: false,
            expanded: false,
            connections: Vec::new(),
            connections_read_at: None,
            held_until: None,
        }
    }

    pub fn display_name(&self) -> String {
        display_name(&self.process_name, &self.services)
    }

    /// Why the row's controls are off (language-dependent).
    pub fn inline_hint(&self, lang: Lang, edit_hint: Option<&str>) -> Option<String> {
        if let Some(hint) = edit_hint {
            return Some(hint.to_string());
        }
        if let Some(reason) = self.protected_reason(lang) {
            return Some(reason);
        }
        if is_service_host(&self.process_name) {
            return Some(text(lang, "Inline_ServiceHost"));
        }
        None
    }

    pub fn protected_reason(&self, lang: Lang) -> Option<String> {
        if !self.is_protected {
            return None;
        }
        if !self.networking_services.is_empty() {
            return Some(tr(lang, "Process_ProtectedNetworking", &[&self.networking_services.join(", ")]));
        }
        if is_service_host(&self.process_name) && self.services.is_empty() {
            return Some(text(lang, "Process_ProtectedUnknown"));
        }
        Some(text(lang, "Process_ProtectedWindows"))
    }

    pub fn can_edit_inline(&self, lang: Lang, edit_hint: Option<&str>) -> bool {
        self.inline_hint(lang, edit_hint).is_none()
    }

    pub fn can_edit_limit_inline(&self, lang: Lang, edit_hint: Option<&str>) -> bool {
        self.can_edit_inline(lang, edit_hint) && !self.is_blocked
    }

    pub fn limit_text(&self, lang: Lang) -> String {
        self.limit_text_unit(lang, RateDisplayUnit::BytesPerSecond)
    }

    pub fn limit_text_unit(&self, lang: Lang, unit: RateDisplayUnit) -> String {
        if self.is_protected {
            return text(lang, "Limit_Protected");
        }
        if self.is_blocked {
            return text(lang, "Limit_Blocked");
        }
        let mut parts: Vec<String> = Vec::new();
        if self.down_limit > 0 {
            parts.push(format!("↓{}", speed::format_rate(self.down_limit, unit)));
        }
        if self.up_limit > 0 {
            parts.push(format!("↑{}", speed::format_rate(self.up_limit, unit)));
        }
        if parts.is_empty() {
            text(lang, "Limit_None")
        } else {
            parts.join(" ")
        }
    }

    pub fn limit_hint(&self, lang: Lang, edit_hint: Option<&str>) -> String {
        self.inline_hint(lang, edit_hint).unwrap_or_else(|| {
            text(lang, if self.is_blocked { "Inline_BlockedHint" } else { "Inline_LimitHint" })
        })
    }

    pub fn block_hint(&self, lang: Lang, edit_hint: Option<&str>) -> String {
        self.inline_hint(lang, edit_hint).unwrap_or_else(|| {
            text(lang, if self.is_blocked { "Inline_UnblockHint" } else { "Inline_BlockHint" })
        })
    }

    pub fn block_button_text(&self, lang: Lang) -> String {
        text(lang, if self.is_blocked { "Inline_Unblock" } else { "Inline_Block" })
    }

    pub fn revert_limit_text(&mut self) {
        self.revert_limit_text_unit(RateDisplayUnit::BytesPerSecond);
    }

    /// Puts the typed limit boxes back to the limit in force, in the chosen unit.
    pub fn revert_limit_text_unit(&mut self, unit: RateDisplayUnit) {
        self.down_limit_text = speed::limit_box_text(self.down_limit, unit);
        self.up_limit_text = speed::limit_box_text(self.up_limit, unit);
    }

    /// Re-renders the boxes when the speed unit setting changes (unless the user is typing).
    pub fn apply_speed_unit(&mut self, unit: RateDisplayUnit) {
        if !self.is_editing_limit {
            self.revert_limit_text_unit(unit);
        }
    }

    /// The limits the service reports. The boxes follow unless the user is typing in one.
    pub fn show_limits(&mut self, down: i64, up: i64) {
        self.down_limit = down;
        self.up_limit = up;
        if !self.is_editing_limit {
            self.revert_limit_text();
        }
    }

    /// The limits went through, so the boxes show them even while one still has the cursor.
    pub fn accept_limits(&mut self, down: i64, up: i64) {
        self.down_limit = down;
        self.up_limit = up;
        self.revert_limit_text();
    }

    /// Takes a fresh poll's numbers for the same process.
    pub fn update_from(&mut self, info: &ProcessTrafficInfo) {
        let rate_active = info.current_download_bytes_per_second > 0 || info.current_upload_bytes_per_second > 0;
        self.download_rate = info.current_download_bytes_per_second;
        self.upload_rate = info.current_upload_bytes_per_second;
        self.total_down = info.total_bytes_received;
        self.total_up = info.total_bytes_sent;
        if rate_active {
            self.last_traffic_at = Utc::now();
        } else if info.last_activity_at > self.last_traffic_at {
            self.last_traffic_at = info.last_activity_at;
        }
        let services = info.services.clone().unwrap_or_default();
        if services != self.services {
            self.services = services;
        }
        let networking = info.networking_services.clone().unwrap_or_default();
        if networking != self.networking_services {
            self.networking_services = networking;
        }
        self.is_protected = info.is_protected;
        if info.process_path.is_some() {
            self.process_path = info.process_path.clone();
        }
        self.active_connections = info.active_connection_count;
        if self.held_until.is_some_and(|until| Utc::now() < until) {
            return;
        }
        self.held_until = None;
        self.is_blocked = info.is_blocked;
        self.priority = info.traffic_priority;
        self.show_limits(
            info.download_limit_bytes_per_second.unwrap_or(0),
            info.upload_limit_bytes_per_second.unwrap_or(0),
        );
    }

    /// Applies a poll's process list to the rows, keeping rows (and their typed text, expansion
    /// and connections) for processes that are still running.
    pub fn merge_poll(rows: &mut Vec<ProcessRow>, processes: &[ProcessTrafficInfo]) {
        let mut existing: std::collections::HashMap<u32, usize> =
            rows.iter().enumerate().map(|(i, r)| (r.pid, i)).collect();
        let mut next: Vec<ProcessRow> = Vec::with_capacity(processes.len());
        for info in processes {
            let replaced = existing.remove(&info.process_id);
            let row = match replaced.and_then(|i| {
                let same = rows[i].first_seen_at == info.first_seen_at
                    && rows[i].process_name.eq_ignore_ascii_case(&info.process_name);
                if same {
                    Some(i)
                } else {
                    None
                }
            }) {
                Some(i) => {
                    let mut row = rows[i].clone();
                    row.update_from(info);
                    row
                }
                None => ProcessRow::from_info(info),
            };
            next.push(row);
        }
        *rows = next;
    }
}

/// Row identity for a poll: same process ID, first sighting and name.
pub fn row_matches(row: &ProcessRow, info: &ProcessTrafficInfo) -> bool {
    row.pid == info.process_id
        && row.first_seen_at == info.first_seen_at
        && row.process_name.eq_ignore_ascii_case(&info.process_name)
}

/// How long a row keeps what a change from it shows, while the service catches up.
pub const ROW_CHANGE_HOLD: Duration = Duration::from_secs(2);

/// What a row control asked for, dispatched after the list has been drawn.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum RowActionKind {
    #[default]
    None,
    OpenLimit,
    SetLimit,
    ClearLimit,
    ToggleBlock,
    SetPriority,
    RemoveAll,
}

/// A change from a row, applied to the row immediately and held until the service's snapshot agrees.
#[derive(Clone, Debug, Default)]
pub struct RowOverride {
    pub pid: u32,
    pub blocked: Option<bool>,
    pub limits: Option<(i64, i64)>,
    pub priority: Option<TrafficPriority>,
}

impl ProcessRow {
    pub fn apply_override(&mut self, change: &RowOverride) {
        if let Some(blocked) = change.blocked {
            self.is_blocked = blocked;
        }
        if let Some((down, up)) = change.limits {
            self.accept_limits(down, up);
        }
        if let Some(priority) = change.priority {
            self.priority = priority;
        }
        self.held_until = Some(Utc::now() + chrono::Duration::from_std(ROW_CHANGE_HOLD).unwrap_or_default());
    }
}

// ---------------------------------------------------------------------------------------------
// Filtering and ordering
// ---------------------------------------------------------------------------------------------

/// Apps with no traffic in this window are hidden by "Active only".
pub const ACTIVE_IDLE_WINDOW: Duration = Duration::from_secs(10);

/// Matches a process row against the search box and Active-only toggle.
pub fn matches_process_filter(row: &ProcessRow, search_text: &str, active_only: bool, now: DateTime<Utc>) -> bool {
    if active_only
        && row.download_rate <= 0
        && row.upload_rate <= 0
        && (now - row.last_traffic_at).to_std().unwrap_or_default() > ACTIVE_IDLE_WINDOW
    {
        return false;
    }
    let needle = search_text.trim();
    if needle.is_empty() {
        return true;
    }
    if row.display_name().to_lowercase().contains(&needle.to_lowercase())
        || row.process_name.to_lowercase().contains(&needle.to_lowercase())
    {
        return true;
    }
    row.services.iter().any(|s| s.to_lowercase().contains(&needle.to_lowercase()))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum SortColumn {
    Name,
    Pid,
    #[default]
    Download,
    Upload,
    TotalDown,
    TotalUp,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum SortDirection {
    Ascending,
    #[default]
    Descending,
}

impl SortDirection {
    pub fn toggled(self) -> Self {
        match self {
            SortDirection::Ascending => SortDirection::Descending,
            SortDirection::Descending => SortDirection::Ascending,
        }
    }
}

/// The app list's order: fastest download first, then by name, until a column heading picks another.
/// Ties go by name, then process ID, so two polls with the same numbers give the same order.
pub fn compare_rows(a: &ProcessRow, b: &ProcessRow, column: SortColumn, direction: SortDirection) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let primary = match column {
        SortColumn::Name => a.display_name().to_lowercase().cmp(&b.display_name().to_lowercase()),
        SortColumn::Pid => a.pid.cmp(&b.pid),
        SortColumn::Download => a.download_rate.cmp(&b.download_rate),
        SortColumn::Upload => a.upload_rate.cmp(&b.upload_rate),
        SortColumn::TotalDown => a.total_down.cmp(&b.total_down),
        SortColumn::TotalUp => a.total_up.cmp(&b.total_up),
    };
    if primary != Ordering::Equal {
        return match direction {
            SortDirection::Descending => primary.reverse(),
            SortDirection::Ascending => primary,
        };
    }
    let by_name = a.display_name().to_lowercase().cmp(&b.display_name().to_lowercase());
    if by_name != Ordering::Equal {
        by_name
    } else {
        a.pid.cmp(&b.pid)
    }
}

/// The full list order: pinned rows first, in the order the user pinned them (so they stay put
/// no matter how fast they download or which column is sorted), then the rest by the column's
/// order. Several rows of one pinned app (multiple instances) go by process ID.
fn compare_rows_with_pins(
    a: &ProcessRow,
    b: &ProcessRow,
    column: SortColumn,
    direction: SortDirection,
    pins: &ProcessPins,
) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (pins.rank(&a.process_name), pins.rank(&b.process_name)) {
        (Some(rank_a), Some(rank_b)) => rank_a.cmp(&rank_b).then_with(|| a.pid.cmp(&b.pid)),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => compare_rows(a, b, column, direction),
    }
}

/// Sorts the rows in place (pinned rows stay on top in pin order). Held while the user is
/// editing a limit box so the cursor stays put.
pub fn sort_rows(
    rows: &mut [ProcessRow],
    column: SortColumn,
    direction: SortDirection,
    hold: bool,
    pins: &ProcessPins,
) {
    if hold {
        return;
    }
    rows.sort_by(|a, b| compare_rows_with_pins(a, b, column, direction, pins));
}

// ---------------------------------------------------------------------------------------------
// Whole-overview pin (order frozen)
// ---------------------------------------------------------------------------------------------

/// Stable identity of a row across polls (process ID, first sighting, lowercased name), used
/// to keep the whole overview in place while it is pinned.
pub fn row_order_key(row: &ProcessRow) -> String {
    format!(
        "{}|{}|{}",
        row.pid,
        row.first_seen_at.timestamp_millis(),
        row.process_name.to_lowercase()
    )
}

/// Keeps the frozen base order in step with the rows that exist now: rows that exited drop
/// out, rows that appeared while pinned join at the bottom in the order they arrived.
pub fn update_frozen_order(order: &mut Vec<String>, rows: &[ProcessRow]) {
    let current: Vec<String> = rows.iter().map(row_order_key).collect();
    order.retain(|key| current.iter().any(|k| k == key));
    for key in current {
        if !order.contains(&key) {
            order.push(key);
        }
    }
}

/// Sorts rows while the overview is pinned: pinned apps first in pin order, then every other
/// row in its frozen base order (`frozen`; rows not in it yet go to the end, keeping their
/// arrival order). Rates and the chosen sort column do not move rows in this mode.
pub fn sort_rows_frozen(rows: &mut [ProcessRow], frozen: &[String], pins: &ProcessPins) {
    use std::cmp::Ordering;
    let mut base: HashMap<String, usize> = frozen
        .iter()
        .enumerate()
        .map(|(index, key)| (key.clone(), index))
        .collect();
    let mut next = frozen.len();
    for row in rows.iter() {
        let key = row_order_key(row);
        base.entry(key).or_insert_with(|| {
            let slot = next;
            next += 1;
            slot
        });
    }
    rows.sort_by(|a, b| match (pins.rank(&a.process_name), pins.rank(&b.process_name)) {
        (Some(rank_a), Some(rank_b)) => rank_a.cmp(&rank_b).then_with(|| a.pid.cmp(&b.pid)),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => {
            let slot = |row: &ProcessRow| base.get(&row_order_key(row)).copied().unwrap_or(usize::MAX);
            slot(a).cmp(&slot(b))
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Open connections
// ---------------------------------------------------------------------------------------------

/// One open connection under an expanded row of the app list.
#[derive(Clone, Debug)]
pub struct ConnectionRow {
    pub key: String,
    pub protocol: String,
    pub remote: String,
    pub remote_address: String,
    pub local_port: i32,
    pub since: String,
    pub bytes_received: i64,
    pub bytes_sent: i64,
    pub download_rate: i64,
    pub upload_rate: i64,
}

pub fn connection_key(c: &OpenConnection) -> String {
    format!("{}|{}|{}|{}|{}", c.protocol, c.local_address, c.local_port, c.remote_address, c.remote_port)
}

fn connection_remote(c: &OpenConnection) -> String {
    if let Some(name) = c.remote_ip_name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
        return format!("{name} ({}:{})", c.remote_address, c.remote_port);
    }
    if c.remote_host.as_deref().is_some_and(|h| !h.is_empty()) {
        format!("{}:{}", c.remote_host.as_deref().unwrap_or(""), c.remote_port)
    } else {
        format!("{}:{}", c.remote_address, c.remote_port)
    }
}

impl ConnectionRow {
    pub fn from_connection(c: &OpenConnection) -> Self {
        Self {
            key: connection_key(c),
            protocol: c.protocol.to_uppercase(),
            remote: connection_remote(c),
            remote_address: format!("{}:{}", c.remote_address, c.remote_port),
            local_port: c.local_port,
            since: c.established_at.with_timezone(&chrono::Local).format("%H:%M:%S").to_string(),
            bytes_received: c.bytes_received,
            bytes_sent: c.bytes_sent,
            download_rate: 0,
            upload_rate: 0,
        }
    }

    /// Takes the connection's byte counts; rates are the deltas since the last read.
    pub fn update(&mut self, c: &OpenConnection, seconds: Option<f64>) {
        if let Some(seconds) = seconds.filter(|s| *s > 0.0) {
            self.download_rate = rate_of(c.bytes_received - self.bytes_received, seconds);
            self.upload_rate = rate_of(c.bytes_sent - self.bytes_sent, seconds);
        }
        self.remote = connection_remote(c);
        self.bytes_received = c.bytes_received;
        self.bytes_sent = c.bytes_sent;
    }
}

fn rate_of(bytes: i64, seconds: f64) -> i64 {
    if bytes <= 0 {
        0
    } else {
        (bytes as f64 / seconds).round() as i64
    }
}

/// Brings the rows in line with the connections open now, in the service's order (newest first).
pub fn update_connections(rows: &mut Vec<ConnectionRow>, open: &[OpenConnection], seconds: Option<f64>) {
    let mut seen: Vec<String> = Vec::new();
    for c in open {
        let key = connection_key(c);
        if seen.iter().any(|k| k == &key) {
            continue;
        }
        seen.push(key.clone());
        if let Some(row) = rows.iter_mut().find(|r| r.key == key) {
            row.update(c, seconds);
        } else {
            rows.push(ConnectionRow::from_connection(c));
        }
    }
    rows.retain(|r| seen.iter().any(|k| k == &r.key));
    rows.sort_by_key(|r| seen.iter().position(|k| k == &r.key).unwrap_or(usize::MAX));
}

// ---------------------------------------------------------------------------------------------
// Whole-PC limit card
// ---------------------------------------------------------------------------------------------

/// How the whole-PC limit reads on the Realtime tab.
pub fn pc_limit_rates(lang: Lang, limit: &WholePcLimit) -> String {
    pc_limit_rates_unit(lang, limit, RateDisplayUnit::BytesPerSecond)
}

pub fn pc_limit_rates_unit(lang: Lang, limit: &WholePcLimit, unit: RateDisplayUnit) -> String {
    if limit.is_off() {
        return text(lang, "PcLimit_Off");
    }
    let mut parts: Vec<String> = Vec::new();
    if limit.download_bytes_per_second > 0 {
        parts.push(format!("↓ {}", speed::format_rate(limit.download_bytes_per_second, unit)));
    }
    if limit.upload_bytes_per_second > 0 {
        parts.push(format!("↑ {}", speed::format_rate(limit.upload_bytes_per_second, unit)));
    }
    parts.join("  ")
}

/// Which traffic the whole-PC limit counts.
pub fn pc_limit_scope(lang: Lang, limit: &WholePcLimit) -> String {
    text(
        lang,
        if limit.is_off() {
            "PcLimit_OffHint"
        } else if limit.include_lan {
            "PcLimit_WithLan"
        } else {
            "PcLimit_InternetOnly"
        },
    )
}

/// The whole-PC limit's card state: the limit the service last reported and why the last change
/// from the app didn't take.
#[derive(Clone, Debug, Default)]
pub struct PcLimitCard {
    pub limit: WholePcLimit,
    pub error: Option<String>,
}

impl PcLimitCard {
    /// The service reports the limit in effect. A changed limit answers whatever went wrong.
    pub fn report(&mut self, limit: WholePcLimit) -> bool {
        if self.limit == limit {
            return false;
        }
        self.limit = limit;
        self.error = None;
        true
    }

    /// A reply to PC_LIMIT: valid only when it parses strictly as a limit.
    pub fn report_reply(&mut self, reply: Option<&str>) -> bool {
        if crate::pipe_client::error_of(reply).is_some() {
            return false;
        }
        match reply.and_then(|r| WholePcLimit::parse(r).ok()) {
            Some(limit) => self.report(limit),
            None => false,
        }
    }

    /// The service's answer to a change the app sent; an error stays until the limit changes.
    pub fn answered(&mut self, reply: Option<&str>, sent: WholePcLimit) {
        let error = crate::rules_view::error_of(crate::localization::Lang::En, reply);
        if let Some(err) = error {
            self.error = Some(err);
        } else {
            let parsed = reply.and_then(|r| WholePcLimit::parse(r).ok()).unwrap_or(sent);
            self.report(parsed);
            self.error = None;
        }
    }

    pub fn reconnected(&mut self) -> bool {
        if self.error.is_none() {
            return false;
        }
        self.error = None;
        true
    }
}

// ---------------------------------------------------------------------------------------------
// Ask prompts and tray status
// ---------------------------------------------------------------------------------------------

/// Where an Ask prompt's program tried to go: the looked-up host name when there is one, then
/// the address.
pub fn ask_destination(prompt: &AskPrompt) -> String {
    match prompt.remote_host.as_deref().filter(|h| !h.is_empty()) {
        Some(host) => format!("{}:{} ({})", host, prompt.remote_port, prompt.remote_address),
        None => format!("{}:{}", prompt.remote_address, prompt.remote_port),
    }
}

/// The parsed speed boxes for "Allow with limit": at least one direction must be above zero.
pub fn ask_limit_answer(id: uuid::Uuid, download_kbps: &str, upload_kbps: &str) -> Result<onl_core::models::AskAnswer, &'static str> {
    ask_limit_answer_unit(id, download_kbps, upload_kbps, RateDisplayUnit::BytesPerSecond)
}

pub fn ask_limit_answer_unit(
    id: uuid::Uuid,
    download_kbps: &str,
    upload_kbps: &str,
    unit: RateDisplayUnit,
) -> Result<onl_core::models::AskAnswer, &'static str> {
    let down = speed::try_bytes(download_kbps, unit, 0).ok_or("Inline_BadNumber")?;
    let up = speed::try_bytes(upload_kbps, unit, 0).ok_or("Inline_BadNumber")?;
    if down == 0 && up == 0 {
        return Err("Ask_PromptNeedLimit");
    }
    Ok(onl_core::models::AskAnswer {
        id,
        choice: onl_core::models::AskChoice::Limit,
        download_bytes_per_second: down,
        upload_bytes_per_second: up,
        ..onl_core::models::AskAnswer::default()
    })
}

/// The most a tray icon's tooltip shows.
pub const MAX_TOOLTIP_LENGTH: usize = 127;

/// Cuts text to at most `max_chars` characters, ending in "." when it cut.
pub fn fit_text(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_string();
    }
    if max_chars <= 1 {
        return if max_chars == 1 { ".".into() } else { String::new() };
    }
    let mut kept: String = text.chars().take(max_chars - 1).collect();
    // Prefer cutting at the last space in the second half of what fits.
    if let Some(space) = kept.rfind(' ') {
        let space_chars = kept[..space].chars().count();
        if space_chars * 2 >= max_chars - 1 && space_chars > 0 {
            kept.truncate(space);
        }
    }
    format!("{}.", kept.trim_end())
}

/// How many limits hold now: each app the service limits or blocks, counted once however many
/// processes it runs, plus the whole-PC limit when it is on.
pub fn limits_in_force(processes: &[ProcessTrafficInfo], pc_limit: &WholePcLimit) -> usize {
    let mut names: Vec<String> = Vec::new();
    for p in processes {
        if p.is_blocked || p.download_limit_bytes_per_second.unwrap_or(0) > 0 || p.upload_limit_bytes_per_second.unwrap_or(0) > 0 {
            let name = display_name(&p.process_name, p.services.as_deref().unwrap_or(&[])).to_lowercase();
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    names.len() + usize::from(!pc_limit.is_off())
}

/// What the tray icon says: not connected, paused, stopped, or how many limits hold.
pub fn tray_tooltip(lang: Lang, connected: bool, status: Option<&DiagnosticInfo>, limits: usize) -> String {
    let raw = if !connected {
        text(lang, "Tray_TooltipNotConnected")
    } else if status.is_some_and(|s| s.paused) {
        text(lang, "Tray_TooltipPaused")
    } else if status.is_some_and(|s| !s.running && !s.paused) {
        text(lang, "Tray_TooltipStopped")
    } else {
        match limits {
            0 => text(lang, "Tray_TooltipNoLimits"),
            1 => text(lang, "Tray_TooltipOneLimit"),
            n => tr(lang, "Tray_TooltipLimits", &[&n.to_string()]),
        }
    };
    fit_text(&raw, MAX_TOOLTIP_LENGTH)
}

/// What the header status pill shows.
#[derive(Clone, Debug, Default)]
pub struct StatusPill {
    pub text: String,
    pub detail: Option<String>,
    pub level: StatusLevel,
    pub paused: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StatusLevel {
    #[default]
    Disconnected,
    Connected,
    Warning,
    Error,
}

/// Applies a STATUS reply (or its absence) to the header pill. `paused_detail` is the engine's
/// own wording for what holds the driver while paused.
pub fn status_from_diagnostics(
    lang: Lang,
    diagnostics: Option<&DiagnosticInfo>,
    paused_detail: Option<&str>,
    demo_reason: Option<&str>,
) -> StatusPill {
    if let Some(reason) = demo_reason {
        return StatusPill {
            text: text(lang, "Status_ServiceNotRunning"),
            detail: Some(format!("{} {} ({reason})", text(lang, "Status_ServiceNotRunning_Detail"), text(lang, "Demo_ShowingSampleData"))),
            level: StatusLevel::Error,
            paused: false,
        };
    }
    match diagnostics {
        Some(d) if d.paused => StatusPill {
            text: text(lang, "Status_Paused"),
            detail: Some(paused_detail.map(|s| s.to_string()).unwrap_or_else(|| text(lang, "Status_Paused_Detail"))),
            level: StatusLevel::Warning,
            paused: true,
        },
        None => StatusPill {
            text: text(lang, "Status_Connected"),
            detail: None,
            level: StatusLevel::Connected,
            paused: false,
        },
        Some(d) if d.running => StatusPill {
            text: text(lang, "Status_Connected"),
            detail: None,
            level: StatusLevel::Connected,
            paused: false,
        },
        Some(d) => StatusPill {
            text: text(lang, "Status_EngineFailed"),
            detail: Some(match d.engine_error.as_deref().filter(|e| !e.trim().is_empty()) {
                Some(err) => format!("{} {err}", text(lang, "Status_EngineFailed_Detail")),
                None => text(lang, "Status_EngineFailed_Detail"),
            }),
            level: StatusLevel::Error,
            paused: false,
        },
    }
}

/// What a paused engine's detail says: the auto-pause trigger, why a resume failed or was
/// refused, and what still holds the driver (`EnginePause.PausedDetail`).
pub fn paused_detail(lang: Lang, status: &DiagnosticInfo) -> Option<String> {
    let auto_pause = status
        .auto_paused_by_process
        .as_deref()
        .map(str::trim)
        .filter(|process| !process.is_empty())
        .map(|process| crate::localization::format(lang, "AutoPause_PausedDetail", &[process]));
    let error = status.engine_error.as_deref().filter(|e| !e.trim().is_empty());
    let reason = status.driver_loaded_reason.as_deref().filter(|r| !r.trim().is_empty());
    let mut parts: Vec<String> = Vec::new();
    if let Some(auto_pause) = auto_pause {
        parts.push(auto_pause);
    }
    if let Some(error) = error {
        parts.push(error.to_string());
    }
    if let Some(reason) = reason {
        if error.is_none_or(|error| !error.contains(reason)) {
            parts.push(reason.to_string());
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onl_core::models::{AskChoice, NetworkState};

    fn info(pid: u32, name: &str) -> ProcessTrafficInfo {
        ProcessTrafficInfo { process_id: pid, process_name: name.into(), ..ProcessTrafficInfo::default() }
    }

    #[test]
    fn rows_show_blocked_and_why_controls_are_off() {
        let blocked = ProcessTrafficInfo { is_blocked: true, ..info(7, "steam") };
        assert_eq!(limit_text(Lang::En, &blocked), "Blocked");
        let plain = ProcessRow::from_info(&info(9, "steam"));
        assert_eq!(plain.inline_hint(Lang::En, None), None);
        assert!(plain.can_edit_inline(Lang::En, None));
        let svchost = ProcessRow::from_info(&ProcessTrafficInfo { services: Some(vec!["BITS".into()]), ..info(8, "svchost") });
        assert_eq!(svchost.inline_hint(Lang::En, None).as_deref(), Some("Windows runs several services in this process. Right-click it and choose Set Bandwidth Limit to pick which one to limit."));
        assert_eq!(plain.inline_hint(Lang::En, Some("refused")).as_deref(), Some("refused"));
        assert_eq!(svchost.display_name(), "svchost (BITS)");
        assert_eq!(plain.display_name(), "steam");
        let protected = ProcessRow::from_info(&ProcessTrafficInfo { is_protected: true, ..info(10, "System") });
        assert_eq!(protected.limit_text(Lang::En), "Windows (never limited)");
        assert!(protected.protected_reason(Lang::En).is_some());
    }

    #[test]
    fn row_limits_do_not_overwrite_text_being_typed() {
        let mut row = ProcessRow::from_info(&info(1, "steam"));
        row.show_limits(1500, 0);
        assert_eq!(row.down_limit_text, "2");
        assert_eq!(row.up_limit_text, "");
        row.is_editing_limit = true;
        row.down_limit_text = "300".into();
        row.show_limits(1500, 0);
        assert_eq!(row.down_limit_text, "300");
        row.accept_limits(300 * 1024, 0);
        assert_eq!(row.down_limit_text, "300");
        row.down_limit_text = "x".into();
        row.revert_limit_text();
        assert_eq!(row.down_limit_text, "300");
    }

    #[test]
    fn merge_poll_keeps_row_state_and_replaces_reused_pids() {
        let old = ProcessTrafficInfo { first_seen_at: DateTime::from_timestamp(100, 0).unwrap(), ..info(5, "steam") };
        let mut rows = vec![ProcessRow::from_info(&old)];
        rows[0].down_limit_text = "123".into();
        rows[0].is_editing_limit = true;
        rows[0].expanded = true;

        rows[0].download_rate = 500;
        let mut fresh = old.clone();
        fresh.current_download_bytes_per_second = 4096;
        fresh.total_bytes_received = 9999;
        ProcessRow::merge_poll(&mut rows, &[fresh.clone()]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].download_rate, 4096);
        assert_eq!(rows[0].total_down, 9999);
        assert_eq!(rows[0].down_limit_text, "123", "typing is never overwritten by a poll");
        assert!(rows[0].expanded);

        // Same PID, new process: gets a fresh row.
        let newer = ProcessTrafficInfo { first_seen_at: DateTime::from_timestamp(200, 0).unwrap(), ..info(5, "zoom") };
        ProcessRow::merge_poll(&mut rows, &[newer]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].process_name, "zoom");
        assert!(!rows[0].expanded);
        assert!(!row_matches(&rows[0], &fresh));
    }

    #[test]
    fn priority_pick_reverts_when_the_service_turns_it_down() {
        let mut row = ProcessRow::from_info(&info(1, "steam"));
        row.priority = TrafficPriority::High;
        row.apply_override(&RowOverride { pid: 1, priority: Some(TrafficPriority::High), ..Default::default() });
        assert_eq!(row.priority, TrafficPriority::High);
        row.held_until = None;
        // A poll reporting the old priority replaces the held value.
        let low = ProcessTrafficInfo { traffic_priority: TrafficPriority::Low, ..info(1, "steam") };
        row.update_from(&low);
        assert_eq!(row.priority, TrafficPriority::Low);
    }

    #[test]
    fn process_filter_matches_name_service_and_active_window() {
        let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let mut active = ProcessRow::from_info(&ProcessTrafficInfo { current_download_bytes_per_second: 2048, ..info(1, "steam") });
        active.last_traffic_at = now;
        let mut recently_idle = ProcessRow::from_info(&ProcessTrafficInfo {
            services: Some(vec!["BITS".into(), "DoSvc".into()]),
            ..info(2, "svchost")
        });
        recently_idle.last_traffic_at = now - chrono::Duration::seconds(5);
        let mut stale_idle = ProcessRow::from_info(&info(3, "notepad"));
        stale_idle.last_traffic_at = now - chrono::Duration::seconds(30);

        assert!(matches_process_filter(&active, "ste", true, now));
        assert!(matches_process_filter(&recently_idle, "dosvc", true, now));
        assert!(!matches_process_filter(&stale_idle, "", true, now));
        assert!(matches_process_filter(&stale_idle, "note", false, now));
        assert!(!matches_process_filter(&active, "chrome", false, now));
    }

    #[test]
    fn default_order_is_fastest_download_first_with_stable_ties() {
        let mut a = ProcessRow::from_info(&ProcessTrafficInfo { current_download_bytes_per_second: 100, ..info(2, "zoom") });
        let mut b = ProcessRow::from_info(&ProcessTrafficInfo { current_download_bytes_per_second: 100, ..info(1, "amazon") });
        let c = ProcessRow::from_info(&ProcessTrafficInfo { current_download_bytes_per_second: 500, ..info(3, "steam") });
        a.held_until = None;
        b.held_until = None;
        let mut rows = vec![a, b, c];
        let no_pins = ProcessPins::default();
        sort_rows(&mut rows, SortColumn::Download, SortDirection::Descending, false, &no_pins);
        let pids: Vec<u32> = rows.iter().map(|r| r.pid).collect();
        assert_eq!(pids, vec![3, 1, 2]);
        sort_rows(&mut rows, SortColumn::Name, SortDirection::Ascending, false, &no_pins);
        let names: Vec<String> = rows.iter().map(|r| r.process_name.clone()).collect();
        assert_eq!(names, vec!["amazon", "steam", "zoom"]);
        // Held order doesn't change while editing.
        sort_rows(&mut rows, SortColumn::Pid, SortDirection::Ascending, true, &no_pins);
        assert_eq!(rows.iter().map(|r| r.pid).collect::<Vec<_>>(), vec![1, 3, 2]);
        sort_rows(&mut rows, SortColumn::Pid, SortDirection::Ascending, false, &no_pins);
        assert_eq!(rows.iter().map(|r| r.pid).collect::<Vec<_>>(), vec![1, 2, 3]);
    }

    #[test]
    fn pinned_rows_hold_the_top_in_pin_order_whatever_the_rates_or_sort() {
        let mut pins = ProcessPins::default();
        pins.toggle("zoom");
        pins.toggle("steam");
        let zoom = ProcessRow::from_info(&ProcessTrafficInfo { current_download_bytes_per_second: 10, ..info(2, "zoom") });
        let steam = ProcessRow::from_info(&ProcessTrafficInfo { current_download_bytes_per_second: 500, ..info(3, "steam") });
        let amazon = ProcessRow::from_info(&ProcessTrafficInfo { current_download_bytes_per_second: 100, ..info(1, "amazon") });
        let mut rows = vec![amazon, zoom, steam];

        // zoom was pinned first, so it leads even though steam downloads faster.
        sort_rows(&mut rows, SortColumn::Download, SortDirection::Descending, false, &pins);
        assert_eq!(
            rows.iter().map(|r| r.process_name.as_str()).collect::<Vec<_>>(),
            vec!["zoom", "steam", "amazon"]
        );

        // Rates change wildly on the next poll: pinned rows must not swap places.
        let mut zoom_busy = info(2, "zoom");
        zoom_busy.current_download_bytes_per_second = 9_000_000;
        let mut steam_quiet = info(3, "steam");
        steam_quiet.current_download_bytes_per_second = 1;
        ProcessRow::merge_poll(&mut rows, &[info(1, "amazon"), steam_quiet, zoom_busy]);
        sort_rows(&mut rows, SortColumn::Download, SortDirection::Descending, false, &pins);
        assert_eq!(
            rows.iter().map(|r| (r.process_name.as_str(), r.pid)).collect::<Vec<_>>(),
            vec![("zoom", 2), ("steam", 3), ("amazon", 1)]
        );

        // Sorting by another column keeps the pinned group on top too.
        sort_rows(&mut rows, SortColumn::Name, SortDirection::Ascending, false, &pins);
        assert_eq!(
            rows.iter().map(|r| r.process_name.as_str()).collect::<Vec<_>>(),
            vec!["zoom", "steam", "amazon"]
        );

        // Unpinning a row puts it back into the normal sort position: steam stays pinned on top,
        // then zoom (busiest) and amazon.
        pins.toggle("zoom");
        assert!(!pins.contains("zoom"));
        sort_rows(&mut rows, SortColumn::Download, SortDirection::Descending, false, &pins);
        assert_eq!(
            rows.iter().map(|r| r.process_name.as_str()).collect::<Vec<_>>(),
            vec!["steam", "zoom", "amazon"]
        );
    }

    fn info_with(pid: u32, name: &str, rate: i64) -> ProcessTrafficInfo {
        ProcessTrafficInfo {
            first_seen_at: DateTime::from_timestamp(100, 0).unwrap(),
            current_download_bytes_per_second: rate,
            ..info(pid, name)
        }
    }

    fn row_with(pid: u32, name: &str, rate: i64) -> ProcessRow {
        ProcessRow::from_info(&info_with(pid, name, rate))
    }

    fn names_of(rows: &[ProcessRow]) -> Vec<&str> {
        rows.iter().map(|r| r.process_name.as_str()).collect()
    }

    #[test]
    fn overview_pin_keeps_the_list_in_place_when_rates_change_and_appends_new_rows() {
        let no_pins = ProcessPins::default();
        let mut rows = vec![row_with(3, "steam", 500), row_with(2, "zoom", 10), row_with(1, "amazon", 100)];
        // The user pins the overview in the order shown now.
        let mut order: Vec<String> = rows.iter().map(row_order_key).collect();

        // Next poll: rates change wildly, the service sends another order, firefox appears.
        let incoming = vec![
            info_with(1, "amazon", 9_000_000),
            info_with(9, "firefox", 4000),
            info_with(2, "zoom", 500_000),
            info_with(3, "steam", 1),
        ];
        ProcessRow::merge_poll(&mut rows, &incoming);
        update_frozen_order(&mut order, &rows);
        sort_rows_frozen(&mut rows, &order, &no_pins);
        assert_eq!(names_of(&rows), vec!["steam", "zoom", "amazon", "firefox"]);

        // Firefox stays at the bottom even when it becomes the busiest process.
        let incoming = vec![
            info_with(9, "firefox", 99_000_000),
            info_with(3, "steam", 1),
            info_with(2, "zoom", 1),
            info_with(1, "amazon", 1),
        ];
        ProcessRow::merge_poll(&mut rows, &incoming);
        update_frozen_order(&mut order, &rows);
        sort_rows_frozen(&mut rows, &order, &no_pins);
        assert_eq!(names_of(&rows), vec!["steam", "zoom", "amazon", "firefox"]);

        // Steam exits: its slot drops out and the remaining rows keep their relative order.
        let incoming = vec![info_with(9, "firefox", 1), info_with(1, "amazon", 1), info_with(2, "zoom", 1)];
        ProcessRow::merge_poll(&mut rows, &incoming);
        update_frozen_order(&mut order, &rows);
        sort_rows_frozen(&mut rows, &order, &no_pins);
        assert_eq!(names_of(&rows), vec!["zoom", "amazon", "firefox"]);
        assert_eq!(order.len(), 3, "the exited row is dropped from the frozen order");
    }

    #[test]
    fn overview_pin_keeps_pinned_apps_on_top_and_unpin_returns_to_the_frozen_slot() {
        let mut pins = ProcessPins::default();
        pins.toggle("steam");
        let mut rows = vec![row_with(2, "zoom", 50), row_with(3, "steam", 10), row_with(1, "amazon", 20)];
        // Frozen base order is zoom, steam, amazon (steam sits in the middle underneath its pin).
        let mut order: Vec<String> = rows.iter().map(row_order_key).collect();
        sort_rows_frozen(&mut rows, &order, &pins);
        assert_eq!(names_of(&rows), vec!["steam", "zoom", "amazon"]);

        // Rates change and the service order flips: display order stays put.
        let incoming = vec![info_with(1, "amazon", 9999), info_with(2, "zoom", 1), info_with(3, "steam", 1)];
        ProcessRow::merge_poll(&mut rows, &incoming);
        update_frozen_order(&mut order, &rows);
        sort_rows_frozen(&mut rows, &order, &pins);
        assert_eq!(names_of(&rows), vec!["steam", "zoom", "amazon"]);

        // Pinning an app while frozen lifts it to the top without disturbing the base order.
        pins.toggle("amazon");
        sort_rows_frozen(&mut rows, &order, &pins);
        assert_eq!(names_of(&rows), vec!["steam", "amazon", "zoom"]);

        // Unpinning puts each app back into its frozen base slot.
        pins.toggle("steam");
        pins.toggle("amazon");
        sort_rows_frozen(&mut rows, &order, &pins);
        assert_eq!(names_of(&rows), vec!["zoom", "steam", "amazon"]);
    }

    #[test]
    fn several_rows_of_a_pinned_app_stay_together_by_process_id() {
        let mut pins = ProcessPins::default();
        pins.toggle("Chrome");
        let first = ProcessRow::from_info(&ProcessTrafficInfo { current_download_bytes_per_second: 10, ..info(20, "chrome") });
        let second = ProcessRow::from_info(&ProcessTrafficInfo { current_download_bytes_per_second: 999, ..info(10, "chrome") });
        let other = ProcessRow::from_info(&ProcessTrafficInfo { current_download_bytes_per_second: 5000, ..info(1, "steam") });
        let mut rows = vec![first, second, other];
        sort_rows(&mut rows, SortColumn::Download, SortDirection::Descending, false, &pins);
        // Chrome is pinned once by name (case-insensitively): both instances lead, by PID.
        assert_eq!(rows.iter().map(|r| r.pid).collect::<Vec<_>>(), vec![10, 20, 1]);
        assert_eq!(pins.rank("chrome"), Some(0));
    }

    fn connection(local_port: i32, remote_port: i32, received: i64, sent: i64, host: Option<&str>) -> OpenConnection {
        OpenConnection {
            process_id: 7,
            protocol: "Tcp".into(),
            local_address: "192.168.1.20".into(),
            local_port,
            remote_address: "93.184.216.34".into(),
            remote_port,
            remote_host: host.map(|h| h.to_string()),
            bytes_received: received,
            bytes_sent: sent,
            ..OpenConnection::default()
        }
    }

    #[test]
    fn connections_rates_come_from_the_counts_since_the_last_read() {
        let mut rows = Vec::new();
        let web = connection(50001, 443, 10_000, 1_000, Some("example.com"));
        let dns = connection(50002, 53, 100, 100, None);
        update_connections(&mut rows, &[web.clone(), dns], None);
        let remotes: Vec<String> = rows.iter().map(|r| r.remote.clone()).collect();
        assert_eq!(remotes, vec!["example.com:443", "93.184.216.34:53"]);
        assert!(rows.iter().all(|r| r.download_rate == 0));

        let newer = connection(50003, 80, 0, 0, None);
        let mut web_more = web.clone();
        web_more.bytes_received = 14_096;
        update_connections(&mut rows, &[newer, web_more], Some(2.0));
        let remotes: Vec<String> = rows.iter().map(|r| r.remote.clone()).collect();
        assert_eq!(remotes, vec!["93.184.216.34:80", "example.com:443"]);
        assert_eq!(speed::format_rate(rows[1].download_rate, RateDisplayUnit::BytesPerSecond), "2.0 KB/s");
        assert_eq!(rows[1].upload_rate, 0);
        assert_eq!(rows[1].remote_address, "93.184.216.34:443");

        // The same connection twice shows once.
        let mut dup = Vec::new();
        update_connections(&mut dup, &[web.clone(), web.clone()], None);
        assert_eq!(dup.len(), 1);

        // A saved IP name replaces the DNS host in the row, with the address kept beside it.
        let mut named = web;
        named.remote_ip_name = Some("Example server".into());
        update_connections(&mut rows, &[named], Some(1.0));
        assert_eq!(rows[0].remote, "Example server (93.184.216.34:443)");
    }

    #[test]
    fn pc_limit_card_reports_strictly_and_keeps_errors_until_the_limit_changes() {
        let mut card = PcLimitCard::default();
        assert!(!card.report_reply(Some(r#"{"ok":true}"#)));
        assert!(card.limit.is_off());
        let limit = WholePcLimit { download_bytes_per_second: 1024, upload_bytes_per_second: 0, include_lan: false, follow_line: false };
        assert!(card.report_reply(Some(r#"{"downloadBytesPerSecond":1024,"uploadBytesPerSecond":0,"includeLan":false}"#)));
        assert_eq!(card.limit, limit);
        card.answered(Some(r#"{"error":"nope"}"#), limit);
        assert!(card.error.as_deref().is_some_and(|e| e.contains("nope")));
        // The same limit again leaves the error up.
        assert!(!card.report(limit));
        assert!(card.error.is_some());
        // A different limit clears it.
        assert!(card.report(WholePcLimit::OFF));
        assert!(card.error.is_none());
        card.answered(Some(r#"{"downloadBytesPerSecond":2048,"uploadBytesPerSecond":0,"includeLan":false}"#), limit);
        assert_eq!(card.limit.download_bytes_per_second, 2048);
        assert_eq!(pc_limit_rates(Lang::En, &card.limit), "↓ 2.0 KB/s");
        assert_eq!(pc_limit_rates(Lang::En, &WholePcLimit::OFF), "Off");
        assert_eq!(pc_limit_scope(Lang::En, &card.limit), "Internet traffic, all apps share it");
    }

    #[test]
    fn ask_prompt_text_and_limit_answer() {
        let id = uuid::Uuid::new_v4();
        let named = AskPrompt {
            process_name: "tool".into(),
            protocol: "Tcp".into(),
            remote_address: "93.184.216.34".into(),
            remote_port: 443,
            remote_host: Some("example.com".into()),
            held_packets: 3,
            ..AskPrompt::default()
        };
        let bare = AskPrompt { remote_address: "1.1.1.1".into(), remote_port: 53, ..AskPrompt::default() };
        assert_eq!(ask_destination(&named), "example.com:443 (93.184.216.34)");
        assert_eq!(ask_destination(&bare), "1.1.1.1:53");

        assert_eq!(ask_limit_answer(id, "", " ").unwrap_err(), "Ask_PromptNeedLimit");
        assert_eq!(ask_limit_answer(id, "fast", "").unwrap_err(), "Inline_BadNumber");
        assert_eq!(ask_limit_answer(id, "-5", "").unwrap_err(), "Inline_BadNumber");
        let answer = ask_limit_answer(id, "100", "").unwrap();
        assert_eq!(answer.id, id);
        assert_eq!(answer.choice, AskChoice::Limit);
        assert_eq!(answer.download_bytes_per_second, 100 * 1024);
        assert_eq!(answer.upload_bytes_per_second, 0);
    }

    #[test]
    fn tray_tooltip_and_limits_in_force() {
        let mut a = info(1, "msedge");
        a.download_limit_bytes_per_second = Some(1024);
        let mut b = info(2, "msedge");
        b.is_blocked = true;
        let mut c = info(3, "svchost");
        c.services = Some(vec!["BITS".into()]);
        c.download_limit_bytes_per_second = Some(512);
        let mut d = info(4, "svchost");
        d.services = Some(vec!["BITS".into()]);
        d.upload_limit_bytes_per_second = Some(512);
        let processes = vec![a, b, c, d, info(5, "steam")];
        assert_eq!(limits_in_force(&processes, &WholePcLimit::OFF), 2);
        let pc = WholePcLimit { download_bytes_per_second: 1024, ..WholePcLimit::OFF };
        assert_eq!(limits_in_force(&processes, &pc), 3);
        assert_eq!(tray_tooltip(Lang::En, true, None, 3), "OpenNetLimit-RS (3 limits active)");
        assert_eq!(tray_tooltip(Lang::En, true, None, 1), "OpenNetLimit-RS (1 limit active)");
        assert_eq!(tray_tooltip(Lang::En, true, None, 0), "OpenNetLimit-RS (no limits active)");
        assert_eq!(tray_tooltip(Lang::En, false, None, 0), "OpenNetLimit-RS (not connected to the service)");
        let paused = DiagnosticInfo { paused: true, running: false, ..DiagnosticInfo::new() };
        assert_eq!(tray_tooltip(Lang::En, true, Some(&paused), 2), "OpenNetLimit-RS (paused)");
        let stopped = DiagnosticInfo { running: false, paused: false, engine_error: Some("boom".into()), ..DiagnosticInfo::new() };
        assert_eq!(tray_tooltip(Lang::En, true, Some(&stopped), 2), "OpenNetLimit-RS (engine stopped)");
        assert_eq!(fit_text("hello world", 8), "hello.");
    }

    #[test]
    fn status_pill_handles_paused_failed_and_demo() {
        let paused = DiagnosticInfo {
            paused: true,
            running: false,
            driver_loaded_reason: Some("game guard still holds the driver".into()),
            ..DiagnosticInfo::new()
        };
        let pill = status_from_diagnostics(Lang::En, Some(&paused), paused_detail(Lang::En, &paused).as_deref(), None);
        assert_eq!(pill.text, "Paused");
        assert!(pill.detail.as_deref().unwrap().contains("game guard"));
        assert!(pill.paused);

        let failed = DiagnosticInfo { running: false, engine_error: Some("no driver".into()), ..DiagnosticInfo::new() };
        let pill = status_from_diagnostics(Lang::En, Some(&failed), None, None);
        assert_eq!(pill.text, "Failed to start");
        assert!(pill.detail.unwrap().contains("no driver"));

        let demo = status_from_diagnostics(Lang::En, None, None, Some("Service not running"));
        assert_eq!(demo.text, "Service not running");
        assert_eq!(demo.level, StatusLevel::Error);

        let connected = status_from_diagnostics(Lang::En, Some(&DiagnosticInfo { running: true, ..DiagnosticInfo::new() }), None, None);
        assert_eq!(connected.text, "Connected");
    }

    #[test]
    fn paused_detail_combines_error_and_holder_once() {
        let both = DiagnosticInfo {
            engine_error: Some("resume refused: holder pid 42".into()),
            driver_loaded_reason: Some("holder pid 42".into()),
            ..DiagnosticInfo::new()
        };
        assert_eq!(paused_detail(Lang::En, &both).as_deref(), Some("resume refused: holder pid 42"));
        let different = DiagnosticInfo {
            engine_error: Some("driver busy".into()),
            driver_loaded_reason: Some("pid 42".into()),
            ..DiagnosticInfo::new()
        };
        assert_eq!(paused_detail(Lang::En, &different).as_deref(), Some("driver busy pid 42"));
        let auto = DiagnosticInfo { auto_paused_by_process: Some("vgc".into()), ..DiagnosticInfo::new() };
        assert_eq!(
            paused_detail(Lang::En, &auto).as_deref(),
            Some("Auto-paused while vgc is running.")
        );
        assert_eq!(
            paused_detail(Lang::En, &DiagnosticInfo { auto_paused_by_process: Some("vgc".into()), engine_error: Some("holder pid 42".into()), ..DiagnosticInfo::new() }).as_deref(),
            Some("Auto-paused while vgc is running. holder pid 42")
        );
        let none = DiagnosticInfo::new();
        assert_eq!(paused_detail(Lang::En, &none), None);
    }

    #[test]
    fn shared_note_names_other_services() {
        let services = vec!["BITS".to_string(), "DoSvc".to_string(), "wuauserv".to_string()];
        assert_eq!(shared_note(Lang::En, "BITS", &services).as_deref(), Some("DoSvc, wuauserv run in the same process as BITS, so this limit slows them too."));
        assert_eq!(shared_note(Lang::En, "BITS", &["BITS".to_string()]), None);
        let _ = NetworkState::default();
    }

    #[test]
    fn speed_unit_applies_to_row_limits_and_whole_pc_text() {
        let mut row = ProcessRow::from_info(&ProcessTrafficInfo {
            download_limit_bytes_per_second: Some(2_500_000),
            upload_limit_bytes_per_second: Some(125_000),
            ..info(1, "steam")
        });
        assert_eq!(row.limit_text_unit(Lang::En, RateDisplayUnit::BitsPerSecond), "↓20.0 Mbps ↑1.0 Mbps");
        row.apply_speed_unit(RateDisplayUnit::BitsPerSecond);
        assert_eq!(row.down_limit_text, "20000");
        assert_eq!(row.up_limit_text, "1000");
        row.is_editing_limit = true;
        row.down_limit_text = "5 Mbps".into();
        row.apply_speed_unit(RateDisplayUnit::BytesPerSecond);
        assert_eq!(row.down_limit_text, "5 Mbps", "typing is not overwritten by a unit change");
        let limit = WholePcLimit { download_bytes_per_second: 2_500_000, upload_bytes_per_second: 0, include_lan: false, follow_line: false };
        assert_eq!(pc_limit_rates_unit(Lang::En, &limit, RateDisplayUnit::BitsPerSecond), "↓ 20.0 Mbps");
    }

    #[test]
    fn host_programs_are_recognized() {
        assert!(is_host_program("java", None));
        assert!(is_host_program("javaw.exe", None));
        assert!(is_host_program("node", Some(r"C:\Program Files\nodejs\node.exe")));
        assert!(is_host_program("python", None));
        assert!(is_host_program("python", Some(r"C:\Users\x\AppData\Local\Microsoft\WindowsApps\python3.12.exe")));
        assert!(is_host_program("python3.14t", None));
        assert!(is_host_program("msedgewebview2", Some(r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\1\msedgewebview2.exe")));
        assert!(is_host_program("pwsh", None));
        assert!(!is_host_program("steam", None));
        assert!(!is_host_program("pythonista", None));
        assert!(!is_host_program("msedge", None));
    }

    #[test]
    fn app_rows_group_by_process_name_with_exceptions() {
        let rows = vec![
            row_with(1, "chrome", 100),
            row_with(2, "chrome", 200),
            row_with(3, "steam", 50),
            row_with(4, "java", 10),
            row_with(5, "java", 20),
            row_with(6, "firefox", 30),
            row_with(7, "firefox", 40),
        ];
        let mut separate = BandwidthRule { process_name: Some("firefox".into()), limit_each_process: true, ..BandwidthRule::default() };
        separate.enabled = true;
        let visible: Vec<usize> = (0..rows.len()).collect();
        let groups = group_visible_rows(&rows, &visible, &[separate]);
        let summary: Vec<(String, usize)> = groups.iter().map(|g| (g.key.clone(), g.rows.len())).collect();
        assert_eq!(
            summary,
            vec![
                ("app:chrome".to_string(), 2),
                ("app:steam".to_string(), 1),
                ("row:4".to_string(), 1),
                ("row:5".to_string(), 1),
                ("row:6".to_string(), 1),
                ("row:7".to_string(), 1),
            ]
        );
        assert!(groups[0].is_multi());
        assert!(!groups[1].is_multi());
        // Without the each-process rule, firefox groups too.
        let groups = group_visible_rows(&rows, &visible, &[]);
        assert!(groups.iter().any(|g| g.key == "app:firefox" && g.rows == vec![5, 6]));
    }

    #[test]
    fn display_label_prefers_file_description_but_keeps_service_names() {
        assert_eq!(app_display_label("msedge", &[], Some("Microsoft Edge")), "Microsoft Edge");
        assert_eq!(app_display_label("msedge", &[], Some("  ")), "msedge");
        assert_eq!(app_display_label("msedge", &[], None), "msedge");
        assert_eq!(app_display_label("svchost", &["BITS".into()], Some("Host Process")), "svchost (BITS)");
    }
}
