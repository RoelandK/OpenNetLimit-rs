//! Built-in demo backend: an in-memory stand-in for the service that speaks the same one-line
//! command protocol over [`CommandSink`]. It is used when `\\.\pipe\OpenNetLimit` is unavailable
//! (or when the user turns demo mode on) so the window stays fully usable without the admin
//! service. The sample data is modeled on the original `MarketingFixtures.cs`.

use crate::history::{HistoryEntry, TopEntry};
use crate::pipe_client::error_of;
use crate::sink::CommandSink;
use chrono::{DateTime, Datelike, Duration, Timelike, Utc};
use onl_core::ipc::DiagnosticInfo;
use onl_core::models::*;
use serde_json::{json, Value};
use std::collections::HashMap;
use uuid::Uuid;

struct DemoProcess {
    info: ProcessTrafficInfo,
    base_down: i64,
    base_up: i64,
    phase: f64,
}

#[derive(Clone)]
struct DemoConn {
    protocol: String,
    local_port: i32,
    remote_address: String,
    remote_port: i32,
    remote_host: Option<String>,
    bytes_received: i64,
    bytes_sent: i64,
    rate_received: i64,
    rate_sent: i64,
}

pub struct DemoService {
    pub rules: Vec<BandwidthRule>,
    pub alerts: Vec<BandwidthAlertRule>,
    pub pc_limit: WholePcLimit,
    pub ask_enabled: bool,
    pub pending: Vec<AskPrompt>,
    pub paused: bool,
    pub stay_paused: bool,
    pub network: NetworkState,
    pub history: HistoryRetention,
    started_at: DateTime<Utc>,
    tick: u64,
    processes: Vec<DemoProcess>,
    quota_used: HashMap<Uuid, i64>,
    alert_events: Vec<BandwidthAlertEvent>,
    connections: HashMap<u32, Vec<DemoConn>>,
    connections_tick: HashMap<u32, u64>,
}

fn kb(v: i64) -> i64 {
    v * 1024
}
fn mb(v: i64) -> i64 {
    v * 1024 * 1024
}
fn gb(v: i64) -> i64 {
    v * 1024 * 1024 * 1024
}

impl Default for DemoService {
    fn default() -> Self {
        Self::new()
    }
}

impl DemoService {
    pub fn new() -> Self {
        let now = Utc::now();
        let process = |pid: u32, name: &str, path: Option<&str>, down: i64, up: i64, phase: f64| DemoProcess {
            info: ProcessTrafficInfo {
                process_id: pid,
                process_name: name.to_string(),
                process_path: path.map(|p| p.to_string()),
                first_seen_at: now - Duration::minutes(30),
                last_activity_at: now,
                ..ProcessTrafficInfo::default()
            },
            base_down: down,
            base_up: up,
            phase,
        };

        let mut processes = vec![
            process(18432, "msedge", Some(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"), mb(84) / 10, kb(620), 0.3),
            process(10288, "steam", Some(r"C:\Program Files (x86)\Steam\steam.exe"), mb(61) / 10, mb(12) / 10, 1.7),
            process(22576, "OneDrive", Some(r"C:\Users\user\AppData\Local\Microsoft\OneDrive\OneDrive.exe"), mb(27) / 10, kb(480), 2.9),
            process(30844, "Teams", Some(r"C:\Users\user\AppData\Local\Microsoft\Teams\current\Teams.exe"), kb(640), kb(190), 4.1),
            process(6220, "chrome", Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe"), mb(34) / 10, kb(310), 5.2),
            process(7712, "discord", Some(r"C:\Users\user\AppData\Local\Discord\app-1.0.9\Discord.exe"), kb(420), kb(150), 0.9),
            process(9120, "Spotify", Some(r"C:\Users\user\AppData\Roaming\Spotify\Spotify.exe"), kb(280), kb(40), 3.6),
            process(4412, "obs64", Some(r"C:\Program Files\obs-studio\bin\64bit\obs64.exe"), kb(120), kb(540), 1.2),
        ];
        let mut svchost = process(1532, "svchost", Some(r"C:\Windows\System32\svchost.exe"), kb(210), kb(42), 2.3);
        svchost.info.services = Some(vec!["BITS".into(), "DoSvc".into()]);
        processes.push(svchost);
        let mut system = process(4, "System", None, kb(18), kb(6), 0.1);
        system.info.is_protected = true;
        system.info.networking_services = Some(vec!["Dnscache".into()]);
        processes.push(system);
        for (i, p) in processes.iter_mut().enumerate() {
            p.info.total_bytes_received = gb(1) + i as i64 * mb(317);
            p.info.total_bytes_sent = mb(120) + i as i64 * mb(53);
            p.info.active_connection_count = 1 + (i as i32 % 3);
        }

        let weekdays = vec![DayOfWeek::Monday, DayOfWeek::Tuesday, DayOfWeek::Wednesday, DayOfWeek::Thursday, DayOfWeek::Friday];
        let onedrive_id = Uuid::new_v4();
        let rules = vec![
            BandwidthRule {
                name: "Backups".into(),
                process_name: Some("OneDrive".into()),
                upload_bytes_per_second: kb(512),
                quota: Some(QuotaConfig { limit_bytes: gb(2), period: QuotaPeriod::Daily, on_exceeded: QuotaAction::Throttle, throttle_bytes_per_second: kb(64), warning_percent: 80, reset_day: 1 }),
                id: onedrive_id,
                ..BandwidthRule::default()
            },
            BandwidthRule {
                process_name: Some("msedge".into()),
                group_name: Some("Browsers".into()),
                download_bytes_per_second: mb(12),
                upload_bytes_per_second: kb(1536),
                traffic_priority: TrafficPriority::High,
                ..BandwidthRule::default()
            },
            BandwidthRule {
                process_name: Some("chrome".into()),
                group_name: Some("Browsers".into()),
                download_bytes_per_second: mb(8),
                upload_bytes_per_second: mb(1),
                ..BandwidthRule::default()
            },
            BandwidthRule {
                name: "Work hours".into(),
                process_name: Some("steam".into()),
                group_name: Some("Games".into()),
                download_bytes_per_second: mb(2),
                schedule: Some(RuleSchedule {
                    start_time: TimeOfDay::from_hms(9, 0, 0),
                    end_time: TimeOfDay::from_hms(17, 0, 0),
                    more_hours: None,
                    active_days: Some(weekdays),
                }),
                ..BandwidthRule::default()
            },
            BandwidthRule {
                process_path: Some(r"C:\Program Files\Spotify\Spotify.exe".into()),
                action: RuleAction::Block,
                enabled: false,
                ..BandwidthRule::default()
            },
        ];

        let alerts = vec![
            BandwidthAlertRule {
                name: "Big download".into(),
                direction: RuleDirection::Download,
                threshold_bytes_per_second: mb(50),
                cooldown_seconds: 300,
                ..BandwidthAlertRule::default()
            },
            BandwidthAlertRule {
                name: "Stream upload".into(),
                process_name: Some("obs64".into()),
                direction: RuleDirection::Upload,
                threshold_bytes_per_second: mb(4),
                cooldown_seconds: 600,
                ..BandwidthAlertRule::default()
            },
        ];

        let mut quota_used = HashMap::new();
        quota_used.insert(onedrive_id, gb(2) - mb(521));

        let alert_events = vec![BandwidthAlertEvent {
            rule_id: alerts[0].id,
            rule_name: "Big download".into(),
            process_id: 10288,
            process_name: "steam".into(),
            direction: RuleDirection::Download,
            observed_bytes_per_second: mb(56),
            threshold_bytes_per_second: mb(50),
            triggered_at: now - Duration::minutes(8),
            message: "steam downloaded at 56.0 MB/s, over the alert's 50.0 MB/s.".into(),
            ..BandwidthAlertEvent::default()
        }];

        let pending = vec![AskPrompt {
            id: Uuid::new_v4(),
            process_name: "newapp".into(),
            process_path: Some(r"C:\Users\user\Downloads\newapp.exe".into()),
            process_ids: vec![25012],
            protocol: "Tcp".into(),
            remote_address: "93.184.216.34".into(),
            remote_port: 443,
            remote_host: Some("updates.example.com".into()),
            first_attempt_at: now - Duration::seconds(40),
            last_attempt_at: now - Duration::seconds(3),
            held_packets: 14,
        }];

        let mut demo = Self {
            rules,
            alerts,
            pc_limit: WholePcLimit {
                download_bytes_per_second: mb(20),
                upload_bytes_per_second: mb(3),
                include_lan: false,
            },
            ask_enabled: false,
            pending,
            paused: false,
            stay_paused: false,
            network: NetworkState { metered_by_user: None, metered: false, network_names: vec!["Home WiFi".into()] },
            history: HistoryRetention { hourly_days: 90, daily_days: 365 },
            started_at: now - Duration::hours(2),
            tick: 0,
            processes,
            quota_used,
            alert_events,
            connections: HashMap::new(),
            connections_tick: HashMap::new(),
        };
        demo.sort_rules();
        demo.apply_effective();
        demo
    }

    fn sort_rules(&mut self) {
        // The service tries rules with the highest priority number first; ties keep the order added.
        self.rules.sort_by(|a, b| b.priority.cmp(&a.priority));
    }

    /// Recomputes each demo process's effective limits, block state and priority from the rules.
    fn apply_effective(&mut self) {
        let now = Utc::now();
        let network = self.network.clone();
        let used_snapshot = self.quota_used.clone();
        for spec in &mut self.processes {
            let mut blocked = false;
            let mut down: Option<i64> = None;
            let mut up: Option<i64> = None;
            let mut priority = TrafficPriority::Normal;
            for rule in &self.rules {
                if rule.has_connection_filters() || !rule.is_active_at(now, Some(&network)) {
                    continue;
                }
                if !rule.matches_process_services(
                    &spec.info.process_name,
                    spec.info.process_path.as_deref(),
                    spec.info.services.as_deref(),
                ) {
                    continue;
                }
                match rule.action {
                    RuleAction::Block => blocked = true,
                    RuleAction::Allow => {}
                    RuleAction::Limit => {
                        priority = rule.traffic_priority;
                        let mut d = (rule.direction != RuleDirection::Upload && rule.download_bytes_per_second > 0)
                            .then_some(rule.download_bytes_per_second);
                        let mut u = (rule.direction != RuleDirection::Download && rule.upload_bytes_per_second > 0)
                            .then_some(rule.upload_bytes_per_second);
                        if let Some(quota) = &rule.quota {
                            let used = used_snapshot.get(&rule.id).copied().unwrap_or(0);
                            if used >= quota.limit_bytes {
                                match quota.on_exceeded {
                                    QuotaAction::Block => blocked = true,
                                    QuotaAction::Throttle => {
                                        if let Some(cur) = d {
                                            d = Some(cur.min(quota.throttle_bytes_per_second));
                                        }
                                        if let Some(cur) = u {
                                            u = Some(cur.min(quota.throttle_bytes_per_second));
                                        }
                                    }
                                    QuotaAction::WarnOnly => {}
                                }
                            }
                        }
                        down = d;
                        up = u;
                    }
                }
                break;
            }
            if spec.info.is_protected {
                blocked = false;
                down = None;
                up = None;
            }
            spec.info.is_blocked = blocked;
            spec.info.download_limit_bytes_per_second = if blocked { None } else { down };
            spec.info.upload_limit_bytes_per_second = if blocked { None } else { up };
            spec.info.traffic_priority = priority;
        }
    }

    fn advance(&mut self) {
        self.tick = self.tick.wrapping_add(1);
        let now = Utc::now();
        let paused = self.paused;
        // Data caps fill over minutes: accrue a little each tick for every rule that has one.
        let quota_rules: Vec<(Uuid, i64)> = self
            .rules
            .iter()
            .filter_map(|r| r.quota.as_ref().map(|q| (r.id, q.limit_bytes)))
            .collect();
        for (id, limit) in quota_rules {
            if !paused {
                let used = self.quota_used.entry(id).or_insert(0);
                *used = (*used + (limit / 2000).max(1024)).min(limit + limit / 4);
            }
        }
        for spec in &mut self.processes {
            let wave = 0.78 + 0.22 * ((spec.phase + self.tick as f64 * 0.35).sin() * 0.5 + 0.5);
            let has_traffic = spec.base_down > 0 || spec.base_up > 0;
            let down = if paused || !has_traffic { 0 } else { (spec.base_down as f64 * wave) as i64 };
            let up = if paused || !has_traffic { 0 } else { (spec.base_up as f64 * (0.9 + 0.2 * wave)) as i64 };
            spec.info.current_download_bytes_per_second = down;
            spec.info.current_upload_bytes_per_second = up;
            spec.info.add_bytes_received(down);
            spec.info.add_bytes_sent(up);
            if down > 0 || up > 0 {
                spec.info.last_activity_at = now;
            }
        }
        self.apply_effective();
    }

    fn status(&self) -> DiagnosticInfo {
        let now = Utc::now();
        let active_rules = self
            .rules
            .iter()
            .filter(|r| r.is_active_at(now, Some(&self.network)))
            .count() as i32;
        DiagnosticInfo {
            protocol_version: onl_core::ipc::PROTOCOL_VERSION,
            running: !self.paused,
            engine_error: None,
            paused: self.paused,
            stay_paused: self.stay_paused,
            driver_loaded_reason: None,
            changes_refused: None,
            active_flows: self.processes.iter().map(|p| p.info.active_connection_count).sum(),
            active_rules,
            network: Some(self.network.clone()),
            packets_delayed: 18432,
            packets_dropped: 512,
            packets_sent: 9_000_000,
            packets_blocked: 1204,
            started_at: self.started_at,
            problem: None,
            stats_retention_days: self.history.daily_days,
            stats_hourly_retention_days: self.history.hourly_days,
            limit_overruns: self.sample_overruns(),
            ..DiagnosticInfo::new()
        }
    }

    /// Stable sample overruns (their times come from the demo's start, so the UI's dedupe
    /// doesn't see a new one on every poll).
    fn sample_overruns(&self) -> Vec<LimitOverrun> {
        let rule_id = |name: Option<&str>| {
            self.rules
                .iter()
                .find(|r| r.process_name.as_deref() == name)
                .map(|r| r.id)
        };
        vec![
            LimitOverrun {
                time: self.started_at + Duration::seconds(45),
                process_name: "OneDrive".into(),
                rule_id: rule_id(Some("OneDrive")),
                rule_name: Some("Backups".into()),
                direction: RuleDirection::Upload,
                limit_bytes_per_second: kb(512),
                measured_bytes_per_second: kb(800),
                adapter: Some("Wi-Fi".into()),
            },
            LimitOverrun {
                time: self.started_at + Duration::seconds(20),
                process_name: "msedge".into(),
                rule_id: rule_id(Some("msedge")),
                rule_name: Some("Browsers".into()),
                direction: RuleDirection::Download,
                limit_bytes_per_second: mb(12),
                measured_bytes_per_second: mb(15),
                adapter: Some("Ethernet".into()),
            },
        ]
    }

    fn history_status(&self, previous: Option<HistoryRetention>) -> HistoryRetentionStatus {
        let now = Utc::now();
        HistoryRetentionStatus {
            hourly_days: self.history.hourly_days,
            daily_days: self.history.daily_days,
            next_cleanup_at: Some(now + Duration::hours(18)),
            last_cleanup_at: Some(now - Duration::hours(6)),
            previous,
        }
    }

    fn snapshot(&self) -> TrafficSnapshot {
        let processes: Vec<ProcessTrafficInfo> = self.processes.iter().map(|p| p.info.clone()).collect();
        TrafficSnapshot {
            timestamp: Utc::now(),
            total_download_bytes_per_second: processes.iter().map(|p| p.current_download_bytes_per_second).sum(),
            total_upload_bytes_per_second: processes.iter().map(|p| p.current_upload_bytes_per_second).sum(),
            processes,
        }
    }

    fn quotas(&self) -> Vec<Value> {
        self.rules
            .iter()
            .filter_map(|rule| {
                let quota = rule.quota.as_ref()?;
                let used = self.quota_used.get(&rule.id).copied().unwrap_or(0);
                let process_name = rule
                    .service_name
                    .clone()
                    .or_else(|| rule.process_name.clone())
                    .or_else(|| rule.process_path.clone())
                    .unwrap_or_default();
                Some(json!({
                    "ruleId": rule.id,
                    "processName": process_name,
                    "processPath": rule.process_path,
                    "serviceName": rule.service_name,
                    "limitBytes": quota.limit_bytes,
                    "usedBytes": used,
                    "baselineBytes": 0,
                    "period": quota.period,
                    "action": quota.on_exceeded,
                    "warningPercent": quota.warning_percent,
                    "isExceeded": used >= quota.limit_bytes,
                }))
            })
            .collect()
    }

    fn hourly_history(&self, process: Option<&str>) -> Vec<HistoryEntry> {
        let now = Utc::now();
        let base_hour = now
            .with_minute(0)
            .and_then(|t| t.with_second(0))
            .and_then(|t| t.with_nanosecond(0))
            .unwrap_or(now);
        let entries: Vec<HistoryEntry> = (0..24)
            .rev()
            .enumerate()
            .map(|(i, hours_ago)| {
                let start = base_hour - Duration::hours(hours_ago);
                let wave = 0.6 + 0.4 * ((i as f64) * 0.55).sin().abs();
                let received = (mb(420) as f64 * wave + mb(160) as f64) as i64;
                let sent = (mb(110) as f64 * wave + mb(30) as f64) as i64;
                HistoryEntry {
                    process_name: "ALL".into(),
                    period: start.format("%Y-%m-%dT%H").to_string(),
                    bytes_received: received,
                    bytes_sent: sent,
                    internet_bytes_received: Some(received * 9 / 10),
                    internet_bytes_sent: Some(sent * 9 / 10),
                    local_bytes_received: Some(received - received * 9 / 10),
                    local_bytes_sent: Some(sent - sent * 9 / 10),
                }
            })
            .collect();
        let filter = process.filter(|p| !p.is_empty() && !p.eq_ignore_ascii_case(crate::history::ALL_PROCESSES));
        match filter {
            None => entries,
            Some(name) => {
                let share = match name.to_ascii_lowercase().as_str() {
                    "msedge" => 0.34,
                    "steam" => 0.26,
                    "onedrive" => 0.12,
                    "chrome" => 0.11,
                    "teams" => 0.06,
                    _ => 0.03,
                };
                entries
                    .into_iter()
                    .map(|mut e| {
                        e.process_name = name.to_string();
                        e.bytes_received = (e.bytes_received as f64 * share) as i64;
                        e.bytes_sent = (e.bytes_sent as f64 * share * 0.8) as i64;
                        e.internet_bytes_received = e.internet_bytes_received.map(|v| (v as f64 * share) as i64);
                        e.internet_bytes_sent = e.internet_bytes_sent.map(|v| (v as f64 * share * 0.8) as i64);
                        e.local_bytes_received = e.local_bytes_received.map(|v| (v as f64 * share) as i64);
                        e.local_bytes_sent = e.local_bytes_sent.map(|v| (v as f64 * share * 0.8) as i64);
                        e
                    })
                    .collect()
            }
        }
    }

    fn daily_history(&self, process: Option<&str>, days: usize) -> Vec<HistoryEntry> {
        let today = Utc::now().date_naive();
        let filter = process.filter(|p| !p.is_empty() && !p.eq_ignore_ascii_case(crate::history::ALL_PROCESSES));
        (0..days.clamp(1, 366))
            .rev()
            .enumerate()
            .map(|(i, days_ago)| {
                let date = today - Duration::days(days_ago as i64);
                let weekday = date.weekday().num_days_from_monday() as f64;
                let weekend = if weekday >= 5.0 { 0.7 } else { 1.0 };
                let wave = 0.75 + 0.25 * ((i as f64) * 0.8 + weekday).sin().abs();
                let share = match filter.map(|n| n.to_ascii_lowercase()) {
                    None => 1.0,
                    Some(ref n) if n == "msedge" => 0.32,
                    Some(ref n) if n == "steam" => 0.24,
                    Some(_) => 0.08,
                    _ => 0.5,
                };
                let received = (gb(8) as f64 * weekend * wave * share) as i64;
                let sent = (gb(1) as f64 * weekend * wave * share) as i64;
                HistoryEntry {
                    process_name: filter.unwrap_or("ALL").to_string(),
                    period: date.format("%Y-%m-%d").to_string(),
                    bytes_received: received,
                    bytes_sent: sent,
                    internet_bytes_received: Some(received * 9 / 10),
                    internet_bytes_sent: Some(sent * 9 / 10),
                    local_bytes_received: Some(received - received * 9 / 10),
                    local_bytes_sent: Some(sent - sent * 9 / 10),
                }
            })
            .collect()
    }

    fn connections_for(&mut self, pid: u32) -> Vec<OpenConnection> {
        if !self.connections.contains_key(&pid) {
            let name = self
                .processes
                .iter()
                .find(|p| p.info.process_id == pid)
                .map(|p| p.info.process_name.clone())
                .unwrap_or_default();
            let templates: Vec<(&str, i32, &str, i32, Option<&str>, i64, i64)> = match name.as_str() {
                "msedge" => vec![
                    ("Tcp", 52444, "142.250.72.14", 443, Some("www.google.com"), 1_400_000, 90_000),
                    ("Tcp", 52445, "104.16.85.20", 443, Some("cdn.jsdelivr.net"), 350_000, 20_000),
                ],
                "steam" => vec![
                    ("Tcp", 52610, "23.45.72.10", 443, Some("steamcdn-a.akamaihd.net"), 2_000_000, 200_000),
                    ("Udp", 27031, "162.254.196.68", 27031, None, 40_000, 30_000),
                ],
                "OneDrive" => vec![("Tcp", 52700, "13.107.42.12", 443, Some("onedrive.live.com"), 300_000, 120_000)],
                "Teams" => vec![("Udp", 50000, "52.113.194.132", 3478, Some("teams.microsoft.com"), 50_000, 30_000)],
                "chrome" => vec![("Tcp", 52800, "142.250.72.14", 443, Some("www.google.com"), 800_000, 40_000)],
                "discord" => vec![("Udp", 52900, "162.159.135.232", 443, Some("discord.com"), 120_000, 35_000)],
                "Spotify" => vec![("Tcp", 53000, "35.186.224.25", 443, Some("spotify.com"), 160_000, 8_000)],
                "svchost" => vec![
                    ("Tcp", 53100, "13.107.4.50", 443, None, 20_000, 4_000),
                    ("Udp", 5353, "224.0.0.251", 5353, None, 2_000, 500),
                ],
                "obs64" => vec![("Tcp", 53200, "34.120.54.10", 443, Some("live.twitch.tv"), 20_000, 60_000)],
                "System" => vec![],
                _ => vec![("Tcp", 53300, "93.184.216.34", 443, Some("example.com"), 30_000, 5_000)],
            };
            let conns = templates
                .into_iter()
                .map(|(proto, local_port, addr, port, host, recv, sent)| DemoConn {
                    protocol: proto.to_string(),
                    local_port,
                    remote_address: addr.to_string(),
                    remote_port: port,
                    remote_host: host.map(|h| h.to_string()),
                    bytes_received: recv,
                    bytes_sent: sent,
                    rate_received: recv,
                    rate_sent: sent,
                })
                .collect();
            self.connections.insert(pid, conns);
            self.connections_tick.insert(pid, self.tick);
        }
        let last = self.connections_tick.insert(pid, self.tick).unwrap_or(self.tick);
        let elapsed = self.tick.saturating_sub(last).max(1) as f64;
        let paused = self.paused;
        let established = Utc::now() - Duration::minutes(4);
        self.connections
            .get_mut(&pid)
            .map(|conns| {
                conns
                    .iter_mut()
                    .map(|c| {
                        if !paused {
                            c.bytes_received += (c.rate_received as f64 * elapsed) as i64;
                            c.bytes_sent += (c.rate_sent as f64 * elapsed) as i64;
                        }
                        OpenConnection {
                            process_id: pid,
                            protocol: c.protocol.clone(),
                            local_address: "192.168.1.20".into(),
                            local_port: c.local_port,
                            remote_address: c.remote_address.clone(),
                            remote_port: c.remote_port,
                            remote_host: c.remote_host.clone(),
                            bytes_received: c.bytes_received,
                            bytes_sent: c.bytes_sent,
                            established_at: established,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn ask_status(&self) -> AskStatus {
        AskStatus {
            enabled: self.ask_enabled,
            pending: self.pending.clone(),
            ..AskStatus::default()
        }
    }

    fn order_above(&self, process_name: &str, process_path: Option<&str>) -> i32 {
        self.rules
            .iter()
            .filter(|r| r.matches_process(process_name, process_path))
            .map(|r| r.priority)
            .max()
            .map(|p| p + 1)
            .unwrap_or(0)
    }

    fn touch(&mut self) {
        self.sort_rules();
        self.apply_effective();
    }
}

fn ok_reply() -> String {
    r#"{"ok":true}"#.to_string()
}

fn error_reply(message: &str) -> String {
    json!({ "error": message }).to_string()
}

fn parse_uuid(payload: &str) -> Option<Uuid> {
    let trimmed = payload.trim();
    match serde_json::from_str::<Value>(trimmed) {
        Ok(Value::String(s)) => Uuid::parse_str(&s).ok(),
        Ok(_) => None,
        // The service's REMOVE_RULE takes the bare id, not a JSON string.
        Err(_) => Uuid::parse_str(trimmed).ok(),
    }
}

impl CommandSink for DemoService {
    fn send(&mut self, command: &str) -> Option<String> {
        Some(self.execute(command))
    }
}

impl DemoService {
    pub fn execute(&mut self, line: &str) -> String {
        let line = line.trim().trim_start_matches('\u{feff}');
        let (verb, payload) = match line.split_once(' ') {
            Some((v, p)) => (v.to_ascii_uppercase(), p.trim()),
            None => (line.to_ascii_uppercase(), ""),
        };
        match verb.as_str() {
            "STATUS" => serde_json::to_string(&self.status()).unwrap_or_else(|_| "{}".into()),
            "SNAPSHOT" => {
                self.advance();
                serde_json::to_string(&self.snapshot()).unwrap_or_else(|_| "{}".into())
            }
            "PROCESSES" => serde_json::to_string(&self.snapshot().processes).unwrap_or_else(|_| "[]".into()),
            "RULES" => serde_json::to_string(&self.rules).unwrap_or_else(|_| "[]".into()),
            "EXPORT_RULES" => serde_json::to_string_pretty(&self.rules).unwrap_or_else(|_| "[]".into()),
            "PC_LIMIT" => serde_json::to_string(&self.pc_limit).unwrap_or_else(|_| "{}".into()),
            "QUOTAS" => Value::Array(self.quotas()).to_string(),
            "ALERT_RULES" => serde_json::to_string(&self.alerts).unwrap_or_else(|_| "[]".into()),
            "ALERT_EVENTS" => serde_json::to_string(&self.alert_events).unwrap_or_else(|_| "[]".into()),
            "ASK" => serde_json::to_string(&self.ask_status()).unwrap_or_else(|_| "{}".into()),
            "PLUGINS" => "[]".into(),
            "GROUPS" => {
                let mut groups: Vec<String> = self.rules.iter().filter_map(|r| r.group_name.clone()).collect();
                groups.sort();
                groups.dedup();
                serde_json::to_string(&groups).unwrap_or_else(|_| "[]".into())
            }
            "GROUP_RULES" => {
                let group = payload.trim();
                let rules: Vec<&BandwidthRule> = self
                    .rules
                    .iter()
                    .filter(|r| r.group_name.as_deref().is_some_and(|g| g.eq_ignore_ascii_case(group)))
                    .collect();
                serde_json::to_string(&rules).unwrap_or_else(|_| "[]".into())
            }
            "CONNECTION_LOG" => {
                let entries = crate::connection_log::demo_entries(Utc::now());
                serde_json::to_string(&entries).unwrap_or_else(|_| "[]".into())
            }
            "HISTORY" => serde_json::to_string(&self.history_status(None)).unwrap_or_else(|_| "{}".into()),
            "SET_HISTORY" => match HistoryRetentionChange::parse(payload) {
                Ok(change) => {
                    let before = self.history;
                    self.history = change.apply_to(before);
                    serde_json::to_string(&self.history_status(Some(before))).unwrap_or_else(|_| "{}".into())
                }
                Err(e) => error_reply(&e),
            },
            "STATS_HOURLY" => {
                let entries = self.hourly_history(if payload.is_empty() { None } else { Some(payload) });
                serde_json::to_string(&entries).unwrap_or_else(|_| "[]".into())
            }
            "STATS_DAILY" => {
                // Newer UIs ask with {"process": ..., "days": N}; older ones pass a process name
                // or nothing and get the sample's 14 days.
                let (process, days) = if payload.trim_start().starts_with('{') {
                    let value: Value = serde_json::from_str(payload).unwrap_or(Value::Null);
                    let process = value
                        .get("process")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let days = value.get("days").and_then(Value::as_u64).unwrap_or(30) as usize;
                    (process, days.clamp(1, 366))
                } else {
                    (if payload.is_empty() { None } else { Some(payload.to_string()) }, 14)
                };
                let entries = self.daily_history(process.as_deref(), days);
                serde_json::to_string(&entries).unwrap_or_else(|_| "[]".into())
            }
            "STATS_TOP" => {
                let days = payload.trim().parse::<i64>().ok().unwrap_or(7).clamp(1, 365);
                // The sample totals stand for a month; scale them to the requested range.
                let factor = days as f64 / 30.0;
                let entries: Vec<TopEntry> = self
                    .processes
                    .iter()
                    .filter(|p| p.info.total_bytes_received > 0)
                    .map(|p| TopEntry {
                        process_name: p.info.process_name.clone(),
                        total_bytes_received: ((p.info.total_bytes_received as f64 * factor) as i64).max(1),
                        total_bytes_sent: ((p.info.total_bytes_sent as f64 * factor) as i64).max(0),
                    })
                    .collect();
                serde_json::to_string(&entries).unwrap_or_else(|_| "[]".into())
            }
            "CONNECTIONS" => {
                if payload.is_empty() {
                    let pids: Vec<u32> = self.processes.iter().map(|p| p.info.process_id).collect();
                    let mut all = Vec::new();
                    for pid in pids {
                        all.extend(self.connections_for(pid));
                    }
                    serde_json::to_string(&all).unwrap_or_else(|_| "[]".into())
                } else {
                    match payload.trim().parse::<u32>() {
                        Ok(pid) => {
                            let conns = self.connections_for(pid);
                            serde_json::to_string(&conns).unwrap_or_else(|_| "[]".into())
                        }
                        Err(_) => error_reply("give a process ID, or nothing for every process"),
                    }
                }
            }
            "ADD_RULE" => match serde_json::from_str::<BandwidthRule>(payload) {
                Ok(mut rule) => {
                    if self.rules.iter().any(|r| r.id == rule.id) {
                        rule.id = Uuid::new_v4();
                    }
                    self.rules.push(rule);
                    self.touch();
                    ok_reply()
                }
                Err(e) => error_reply(&format!("invalid rule: {e}")),
            },
            "UPDATE_RULE" => match serde_json::from_str::<BandwidthRule>(payload) {
                Ok(rule) => match self.rules.iter_mut().find(|r| r.id == rule.id) {
                    Some(existing) => {
                        *existing = rule;
                        self.touch();
                        ok_reply()
                    }
                    None => error_reply(onl_core::ipc::RULE_NOT_FOUND),
                },
                Err(e) => error_reply(&format!("invalid rule: {e}")),
            },
            "REMOVE_RULE" => match parse_uuid(payload) {
                Some(id) => {
                    let before = self.rules.len();
                    self.rules.retain(|r| r.id != id);
                    self.quota_used.remove(&id);
                    if self.rules.len() == before {
                        error_reply(onl_core::ipc::RULE_NOT_FOUND)
                    } else {
                        self.touch();
                        ok_reply()
                    }
                }
                None => error_reply("invalid rule id"),
            },
            "IMPORT_RULES" => match serde_json::from_str::<Vec<BandwidthRule>>(payload) {
                Ok(rules) => {
                    let count = rules.len();
                    for mut rule in rules {
                        if self.rules.iter().any(|r| r.id == rule.id) {
                            rule.id = Uuid::new_v4();
                        }
                        self.rules.push(rule);
                    }
                    self.touch();
                    json!({ "ok": true, "imported": count }).to_string()
                }
                Err(e) => error_reply(&format!("invalid rule list: {e}")),
            },
            "ADD_ALERT_RULE" => match serde_json::from_str::<BandwidthAlertRule>(payload) {
                Ok(mut alert) => {
                    if self.alerts.iter().any(|a| a.id == alert.id) {
                        alert.id = Uuid::new_v4();
                    }
                    self.alerts.push(alert);
                    ok_reply()
                }
                Err(e) => error_reply(&format!("invalid alert rule: {e}")),
            },
            "UPDATE_ALERT_RULE" => match serde_json::from_str::<BandwidthAlertRule>(payload) {
                Ok(alert) => match self.alerts.iter_mut().find(|a| a.id == alert.id) {
                    Some(existing) => {
                        *existing = alert;
                        ok_reply()
                    }
                    None => error_reply("alert rule not found"),
                },
                Err(e) => error_reply(&format!("invalid alert rule: {e}")),
            },
            "REMOVE_ALERT_RULE" => match parse_uuid(payload) {
                Some(id) => {
                    let before = self.alerts.len();
                    self.alerts.retain(|a| a.id != id);
                    if self.alerts.len() == before {
                        error_reply("alert rule not found")
                    } else {
                        ok_reply()
                    }
                }
                None => error_reply("invalid alert rule id"),
            },
            "PAUSE" => {
                let stay = serde_json::from_str::<Value>(payload)
                    .ok()
                    .and_then(|v| v.get("stayPaused").and_then(|b| b.as_bool()))
                    .unwrap_or(false);
                self.paused = true;
                self.stay_paused = stay;
                self.advance();
                serde_json::to_string(&self.status()).unwrap_or_else(|_| "{}".into())
            }
            "RESUME" => {
                self.paused = false;
                self.stay_paused = false;
                serde_json::to_string(&self.status()).unwrap_or_else(|_| "{}".into())
            }
            "SET_PC_LIMIT" => match WholePcLimit::parse(payload) {
                Ok(limit) => {
                    self.pc_limit = limit;
                    ok_reply()
                }
                Err(e) => error_reply(&e),
            },
            "CHANGE_PC_LIMIT" => match WholePcLimitChange::parse(payload) {
                Ok(change) => {
                    self.pc_limit = change.apply_to(self.pc_limit);
                    serde_json::to_string(&self.pc_limit).unwrap_or_else(|_| "{}".into())
                }
                Err(e) => error_reply(&e),
            },
            "SET_ASK_MODE" => {
                let enabled = serde_json::from_str::<Value>(payload)
                    .ok()
                    .and_then(|v| v.get("enabled").and_then(|b| b.as_bool()));
                match enabled {
                    Some(enabled) => {
                        self.ask_enabled = enabled;
                        if !enabled {
                            self.pending.clear();
                        } else if self.pending.is_empty() {
                            // Bring back one sample prompt so the demo shows the Ask flow.
                            self.pending.push(AskPrompt {
                                id: Uuid::new_v4(),
                                process_name: "newapp".into(),
                                process_path: Some(r"C:\Users\user\Downloads\newapp.exe".into()),
                                process_ids: vec![25012],
                                protocol: "Tcp".into(),
                                remote_address: "93.184.216.34".into(),
                                remote_port: 443,
                                remote_host: Some("updates.example.com".into()),
                                first_attempt_at: Utc::now(),
                                last_attempt_at: Utc::now(),
                                held_packets: 1,
                            });
                        }
                        serde_json::to_string(&self.ask_status()).unwrap_or_else(|_| "{}".into())
                    }
                    None => error_reply("invalid ask mode request"),
                }
            }
            "ASK_ANSWER" => match serde_json::from_str::<AskAnswer>(payload) {
                Ok(answer) => {
                    let found = self.pending.iter().position(|p| p.id == answer.id);
                    let Some(index) = found else {
                        return error_reply("that program isn't waiting any more");
                    };
                    let prompt = self.pending.remove(index);
                    let action = match answer.choice {
                        AskChoice::AllowOnce => None,
                        AskChoice::Allow => Some(RuleAction::Allow),
                        AskChoice::Block => Some(RuleAction::Block),
                        AskChoice::Limit => Some(RuleAction::Limit),
                    };
                    if let Some(action) = action {
                        let mut rule = BandwidthRule {
                            process_name: Some(prompt.process_name.clone()),
                            process_path: None,
                            action,
                            download_bytes_per_second: if action == RuleAction::Limit { answer.download_bytes_per_second } else { 0 },
                            upload_bytes_per_second: if action == RuleAction::Limit { answer.upload_bytes_per_second } else { 0 },
                            ..BandwidthRule::default()
                        };
                        rule.priority = self.order_above(&prompt.process_name, None);
                        self.rules.push(rule);
                        self.touch();
                    }
                    serde_json::to_string(&self.ask_status()).unwrap_or_else(|_| "{}".into())
                }
                Err(e) => error_reply(&format!("invalid answer: {e}")),
            },
            "VERIFY_PROCESS" | "GEOIP" | "RELOAD_PLUGINS" | "SET_API_KEY" | "CLEAR_API_KEY" => {
                error_reply("not available in demo mode")
            }
            _ => error_reply("unknown command"),
        }
    }
}

/// Whether a reply from the demo backend is an error (exposed for tests and the UI).
pub fn demo_reply_error(reply: &str) -> Option<String> {
    error_of(Some(reply))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_speaks_the_service_protocol() {
        let mut demo = DemoService::new();
        let status: DiagnosticInfo = serde_json::from_str(&demo.execute("STATUS")).unwrap();
        assert!(status.running);
        assert!(!status.paused);
        assert!(status.active_rules >= 1);
        assert!(status.network.is_some());

        let snapshot: TrafficSnapshot = serde_json::from_str(&demo.execute("SNAPSHOT")).unwrap();
        assert!(!snapshot.processes.is_empty());
        assert!(snapshot.total_download_bytes_per_second > 0);

        let rules: Vec<BandwidthRule> = serde_json::from_str(&demo.execute("RULES")).unwrap();
        assert!(rules.len() >= 4);
        let pc = WholePcLimit::parse(&demo.execute("PC_LIMIT")).unwrap();
        assert!(!pc.is_off());
        let ask: AskStatus = serde_json::from_str(&demo.execute("ASK")).unwrap();
        assert_eq!(ask.pending.len(), 1);
    }

    #[test]
    fn demo_rules_can_be_added_updated_and_removed() {
        let mut demo = DemoService::new();
        let mut rule = BandwidthRule { process_name: Some("discord".into()), action: RuleAction::Block, ..BandwidthRule::default() };
        rule.priority = 99;
        assert_eq!(demo.execute(&format!("ADD_RULE {}", serde_json::to_string(&rule).unwrap())), r#"{"ok":true}"#);
        let snapshot: TrafficSnapshot = serde_json::from_str(&demo.execute("SNAPSHOT")).unwrap();
        let discord = snapshot.processes.iter().find(|p| p.process_name == "discord").unwrap();
        assert!(discord.is_blocked, "the new block rule applies to the demo process");

        rule.action = RuleAction::Allow;
        assert!(demo.execute(&format!("UPDATE_RULE {}", serde_json::to_string(&rule).unwrap())).contains("ok"));
        let snapshot: TrafficSnapshot = serde_json::from_str(&demo.execute("SNAPSHOT")).unwrap();
        let discord = snapshot.processes.iter().find(|p| p.process_name == "discord").unwrap();
        assert!(!discord.is_blocked);

        assert_eq!(demo.execute(&format!("REMOVE_RULE {}", rule.id)), r#"{"ok":true}"#);
        assert!(demo.execute(&format!("UPDATE_RULE {}", serde_json::to_string(&rule).unwrap())).contains("rule not found"));
    }

    #[test]
    fn demo_pause_resume_pc_limit_and_ask_answers() {
        let mut demo = DemoService::new();
        let paused: DiagnosticInfo = serde_json::from_str(&demo.execute(r#"PAUSE {"stayPaused":true}"#)).unwrap();
        assert!(paused.paused && paused.stay_paused && !paused.running);
        let snapshot: TrafficSnapshot = serde_json::from_str(&demo.execute("SNAPSHOT")).unwrap();
        assert_eq!(snapshot.total_download_bytes_per_second, 0, "paused demo has no traffic");
        let resumed: DiagnosticInfo = serde_json::from_str(&demo.execute("RESUME")).unwrap();
        assert!(resumed.running && !resumed.paused && !resumed.stay_paused);

        let changed = WholePcLimit::parse(&demo.execute(r#"CHANGE_PC_LIMIT {"downloadBytesPerSecond":5000}"#)).unwrap();
        assert_eq!(changed.download_bytes_per_second, 5000);
        assert!(demo.execute(r#"CHANGE_PC_LIMIT {"nope":1}"#).contains("error"));

        let ask: AskStatus = serde_json::from_str(&demo.execute("ASK")).unwrap();
        let prompt = &ask.pending[0];
        let answer = AskAnswer {
            id: prompt.id,
            choice: AskChoice::Limit,
            download_bytes_per_second: 2048,
            upload_bytes_per_second: 0,
            ..AskAnswer::default()
        };
        let after: AskStatus = serde_json::from_str(&demo.execute(&format!("ASK_ANSWER {}", serde_json::to_string(&answer).unwrap()))).unwrap();
        assert!(after.pending.is_empty());
        let rules: Vec<BandwidthRule> = serde_json::from_str(&demo.execute("RULES")).unwrap();
        let added = rules.iter().find(|r| r.process_name.as_deref() == Some("newapp")).unwrap();
        assert_eq!(added.action, RuleAction::Limit);
        assert_eq!(added.download_bytes_per_second, 2048);
    }

    #[test]
    fn demo_stats_quotas_connections_and_alerts() {
        let mut demo = DemoService::new();
        let hourly: Vec<HistoryEntry> = serde_json::from_str(&demo.execute("STATS_HOURLY")).unwrap();
        assert_eq!(hourly.len(), 24);
        let steam: Vec<HistoryEntry> = serde_json::from_str(&demo.execute("STATS_HOURLY steam")).unwrap();
        assert!(steam.iter().all(|e| e.process_name == "steam"));
        let daily: Vec<HistoryEntry> = serde_json::from_str(&demo.execute("STATS_DAILY")).unwrap();
        assert_eq!(daily.len(), 14);
        let top: Vec<TopEntry> = serde_json::from_str(&demo.execute("STATS_TOP")).unwrap();
        assert!(!top.is_empty());
        let quotas: Vec<crate::rules_view::QuotaState> = serde_json::from_str(&demo.execute("QUOTAS")).unwrap();
        assert_eq!(quotas.len(), 1);
        assert!(quotas[0].used_bytes > 0);
        let conns: Vec<OpenConnection> = serde_json::from_str(&demo.execute("CONNECTIONS 18432")).unwrap();
        assert!(!conns.is_empty());
        let alerts: Vec<BandwidthAlertRule> = serde_json::from_str(&demo.execute("ALERT_RULES")).unwrap();
        assert_eq!(alerts.len(), 2);
        let events: Vec<BandwidthAlertEvent> = serde_json::from_str(&demo.execute("ALERT_EVENTS")).unwrap();
        assert_eq!(events.len(), 1);
        assert!(demo.execute("DIAGNOSE").contains("unknown command"));

        let log: Vec<crate::connection_log::ConnectionLogEntry> = serde_json::from_str(&demo.execute("CONNECTION_LOG")).unwrap();
        assert_eq!(log.len(), 3);
        assert_eq!(log[0].process_name, "steam");
        assert_eq!(log[2].process_name, "telemetry-agent");
        let status: DiagnosticInfo = serde_json::from_str(&demo.execute("STATUS")).unwrap();
        assert_eq!(status.limit_overruns.len(), 2);
        assert!(status.limit_overruns.iter().any(|o| o.process_name == "OneDrive" && o.adapter.as_deref() == Some("Wi-Fi")));
        assert_eq!(status.stats_hourly_retention_days, 90);
        assert_eq!(status.stats_retention_days, 365);
    }

    #[test]
    fn demo_history_retention_can_be_read_and_changed() {
        let mut demo = DemoService::new();
        let before: HistoryRetentionStatus = serde_json::from_str(&demo.execute("HISTORY")).unwrap();
        assert_eq!(before.hourly_days, 90);
        assert_eq!(before.daily_days, 365);
        assert!(before.previous.is_none());
        assert!(before.next_cleanup_at.is_some());

        let saved: HistoryRetentionStatus = serde_json::from_str(&demo.execute(r#"SET_HISTORY {"hourlyDays":30,"dailyDays":0}"#)).unwrap();
        assert_eq!(saved.hourly_days, 30);
        assert_eq!(saved.daily_days, 0);
        assert_eq!(saved.previous, Some(HistoryRetention { hourly_days: 90, daily_days: 365 }));
        let status: DiagnosticInfo = serde_json::from_str(&demo.execute("STATUS")).unwrap();
        assert_eq!(status.stats_hourly_retention_days, 30);
        assert_eq!(status.stats_retention_days, 0);

        assert!(demo.execute(r#"SET_HISTORY {"dailyDays":7}"#).contains("90 to 3650"));
        assert!(demo.execute(r#"SET_HISTORY {"nope":1}"#).contains("no field"));
    }
}
