use super::{traffic_priority::TrafficPriority, utc_now, FamilyHead};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessTrafficInfo {
    pub process_id: u32,
    #[serde(default)]
    pub process_name: String,
    #[serde(default)]
    pub process_path: Option<String>,
    /// The first of `services`, kept for clients that read one name.
    #[serde(default)]
    pub service_name: Option<String>,
    /// The Windows services running in the process, null when there are none or they aren't known yet.
    #[serde(default)]
    pub services: Option<Vec<String>>,
    /// Windows' own: no rule blocks or slows it.
    #[serde(default)]
    pub is_protected: bool,
    /// The services in it that Windows networking needs (DNS, DHCP and the like), which no rule slows.
    #[serde(default)]
    pub networking_services: Option<Vec<String>>,
    #[serde(default)]
    pub appx_package: Option<String>,
    /// The program whose rule it follows because that one started it, or started what did.
    #[serde(default)]
    pub started_by: Option<String>,
    /// The process `started_by` names.
    #[serde(skip)]
    pub head: Option<FamilyHead>,
    /// What it had moved when it began to follow `head`, which that one's data cap leaves out.
    #[serde(skip)]
    pub bytes_before_head: i64,
    /// The part of `bytes_before_head` that was on the local network.
    #[serde(skip)]
    pub local_bytes_before_head: i64,
    #[serde(default)]
    pub current_download_bytes_per_second: i64,
    #[serde(default)]
    pub current_upload_bytes_per_second: i64,
    #[serde(default)]
    pub total_bytes_received: i64,
    #[serde(default)]
    pub total_bytes_sent: i64,
    /// The part of `total_bytes_received` that came from the local network.
    #[serde(default)]
    pub local_bytes_received: i64,
    /// The part of `total_bytes_sent` that went to the local network.
    #[serde(default)]
    pub local_bytes_sent: i64,
    /// The part of `total_bytes_received` that crossed the network a second time, inside a
    /// VPN's tunnel or as its encrypted side.
    #[serde(skip)]
    pub repeated_bytes_received: i64,
    /// `repeated_bytes_received` for uploads.
    #[serde(skip)]
    pub repeated_bytes_sent: i64,
    /// The repeated bytes, both ways, whose far end has a local address. Rules take that for
    /// the local network; none of it is in `local_bytes_received` or `local_bytes_sent`.
    #[serde(skip)]
    pub repeated_local_bytes: i64,
    #[serde(default)]
    pub download_limit_bytes_per_second: Option<i64>,
    #[serde(default)]
    pub upload_limit_bytes_per_second: Option<i64>,
    /// The rule gives each process the whole limit, or the program runs other apps.
    #[serde(default)]
    pub has_own_limit: bool,
    /// The speed everything under its download limit moved, once that has been well past the
    /// limit for 10 seconds and while it still is.
    #[serde(default)]
    pub download_over_limit_bytes_per_second: Option<i64>,
    #[serde(default)]
    pub upload_over_limit_bytes_per_second: Option<i64>,
    /// Every packet it sends or gets is dropped: a Block rule on it, or a used-up quota that blocks.
    #[serde(default)]
    pub is_blocked: bool,
    /// How it shares the whole-PC limit, from the rule in force on it.
    #[serde(default)]
    pub traffic_priority: TrafficPriority,
    /// The rule in force on it leaves it out of the whole-PC limit.
    #[serde(default)]
    pub skips_pc_limit: bool,
    #[serde(default)]
    pub active_connection_count: i32,
    #[serde(default = "utc_now")]
    pub first_seen_at: DateTime<Utc>,
    #[serde(default = "utc_now")]
    pub last_activity_at: DateTime<Utc>,

    /// `first_seen_at` by the tick count, when the monitor read it.
    #[serde(skip)]
    pub first_seen_at_tick_ms: Option<i64>,

    /// When the oldest name behind its bytes was read, with the tick count it was read at.
    #[serde(skip)]
    pub named_since: Option<(DateTime<Utc>, Option<i64>)>,
}

impl Default for ProcessTrafficInfo {
    fn default() -> Self {
        Self {
            process_id: 0,
            process_name: String::new(),
            process_path: None,
            service_name: None,
            services: None,
            is_protected: false,
            networking_services: None,
            appx_package: None,
            started_by: None,
            head: None,
            bytes_before_head: 0,
            local_bytes_before_head: 0,
            current_download_bytes_per_second: 0,
            current_upload_bytes_per_second: 0,
            total_bytes_received: 0,
            total_bytes_sent: 0,
            local_bytes_received: 0,
            local_bytes_sent: 0,
            repeated_bytes_received: 0,
            repeated_bytes_sent: 0,
            repeated_local_bytes: 0,
            download_limit_bytes_per_second: None,
            upload_limit_bytes_per_second: None,
            has_own_limit: false,
            download_over_limit_bytes_per_second: None,
            upload_over_limit_bytes_per_second: None,
            is_blocked: false,
            traffic_priority: TrafficPriority::Normal,
            skips_pc_limit: false,
            active_connection_count: 0,
            first_seen_at: Utc::now(),
            last_activity_at: Utc::now(),
            first_seen_at_tick_ms: None,
            named_since: None,
        }
    }
}

impl ProcessTrafficInfo {
    pub fn add_bytes_received(&mut self, count: i64) {
        self.add_bytes_received_with_scope(count, 0, false);
    }

    pub fn add_bytes_sent(&mut self, count: i64) {
        self.add_bytes_sent_with_scope(count, 0, false);
    }

    /// Counts bytes received, `local` of them from the local network. `repeated` says they
    /// count for the PC elsewhere (`repeated_bytes_received`).
    pub fn add_bytes_received_with_scope(&mut self, count: i64, local: i64, repeated: bool) {
        self.total_bytes_received = self.total_bytes_received.saturating_add(count);
        if repeated {
            self.repeated_bytes_received = self.repeated_bytes_received.saturating_add(count);
        }
        if local != 0 {
            if repeated {
                self.repeated_local_bytes = self.repeated_local_bytes.saturating_add(local);
            } else {
                self.local_bytes_received = self.local_bytes_received.saturating_add(local);
            }
        }
    }

    /// Counts bytes sent, `local` of them to the local network. `repeated` says they count for
    /// the PC elsewhere (`repeated_bytes_sent`).
    pub fn add_bytes_sent_with_scope(&mut self, count: i64, local: i64, repeated: bool) {
        self.total_bytes_sent = self.total_bytes_sent.saturating_add(count);
        if repeated {
            self.repeated_bytes_sent = self.repeated_bytes_sent.saturating_add(count);
        }
        if local != 0 {
            if repeated {
                self.repeated_local_bytes = self.repeated_local_bytes.saturating_add(local);
            } else {
                self.local_bytes_sent = self.local_bytes_sent.saturating_add(local);
            }
        }
    }

    /// Counts bytes received, `local` of them from the local network.
    pub fn add_bytes_received_with_local(&mut self, count: i64, local: i64) {
        self.add_bytes_received_with_scope(count, local, false);
    }

    /// Counts bytes sent, `local` of them to the local network.
    pub fn add_bytes_sent_with_local(&mut self, count: i64, local: i64) {
        self.add_bytes_sent_with_scope(count, local, false);
    }

    /// Notes bytes that came with a name read at `named_at` (and at `named_at_tick_ms` by the
    /// tick count when known), keeping the oldest name.
    pub fn named_by(&mut self, named_at: DateTime<Utc>, named_at_tick_ms: Option<i64>) {
        let older = match self.named_since {
            None => true,
            Some((seen_utc, seen_tick)) => match (named_at_tick_ms, seen_tick) {
                (Some(ms), Some(seen_ms)) => ms < seen_ms,
                _ => named_at < seen_utc,
            },
        };
        if older {
            self.named_since = Some((named_at, named_at_tick_ms));
        }
    }
}
