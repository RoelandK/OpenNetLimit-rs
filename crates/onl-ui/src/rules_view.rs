//! Pure rule/alert editor drafts and display helpers, ported from `RuleDraft.cs` and
//! `RulesViewModel.cs` (`RuleRow`, `AlertRow`).

use crate::format::{self, BYTES_PER_KB};
use crate::localization::{format as tr, format_owned, text, Lang};
use crate::process_view::is_host_program;
use crate::speed::{self, RateDisplayUnit};
use chrono::Timelike;
use onl_core::models::{
    BandwidthAlertRule, BandwidthRule, DayOfWeek, PortFilter, PortFilterProblem, QuotaAction, QuotaConfig,
    QuotaPeriod, RuleAction, RuleDirection, RuleSchedule, ScheduleHours, TimeOfDay, TrafficPriority,
    TrafficScope,
};
use serde::Deserialize;

pub const DEFAULT_THROTTLE_BYTES_PER_SECOND: i64 = 10 * BYTES_PER_KB;
pub const DEFAULT_WARNING_PERCENT: i32 = 80;

/// The editor field an error is about, so the dialog can mark it and open its section.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DraftField {
    None,
    Target,
    Service,
    Download,
    Upload,
    Start,
    End,
    Quota,
    Throttle,
    Note,
    Scope,
    Port,
    MoreHours,
}

/// The collapsible sections of the rule form.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RuleSection {
    Schedule,
    Connections,
    Networks,
    DataCap,
    Grouping,
}

impl RuleSection {
    pub const ALL: [RuleSection; 5] = [
        RuleSection::Schedule,
        RuleSection::Connections,
        RuleSection::Networks,
        RuleSection::DataCap,
        RuleSection::Grouping,
    ];

    pub fn title_key(self) -> &'static str {
        match self {
            RuleSection::Schedule => "RuleEditor_SectionSchedule",
            RuleSection::Connections => "RuleEditor_SectionConnections",
            RuleSection::Networks => "RuleEditor_SectionNetworks",
            RuleSection::DataCap => "RuleEditor_SectionDataCap",
            RuleSection::Grouping => "RuleEditor_SectionGrouping",
        }
    }

    pub fn index(self) -> usize {
        match self {
            RuleSection::Schedule => 0,
            RuleSection::Connections => 1,
            RuleSection::Networks => 2,
            RuleSection::DataCap => 3,
            RuleSection::Grouping => 4,
        }
    }
}

/// Which section holds a field, so saving with a mistake in a closed section opens it.
pub fn section_of_field(field: DraftField) -> Option<RuleSection> {
    match field {
        DraftField::Start | DraftField::End | DraftField::MoreHours => Some(RuleSection::Schedule),
        DraftField::Scope | DraftField::Port => Some(RuleSection::Connections),
        DraftField::Quota | DraftField::Throttle => Some(RuleSection::DataCap),
        DraftField::Note => Some(RuleSection::Grouping),
        _ => None,
    }
}

/// The rule editor's fields as the user typed them.
#[derive(Clone, Debug)]
pub struct RuleDraft {
    pub name: String,
    pub process_name: String,
    pub process_path: String,
    /// A Windows service, which puts the rule on the svchost it runs in. Stands alone.
    pub service_name: String,
    pub action: RuleAction,
    pub traffic_priority: TrafficPriority,
    pub download_kbps: String,
    pub upload_kbps: String,
    /// The unit the speed boxes and the default throttle use (from Settings).
    pub rate_unit: RateDisplayUnit,
    pub schedule_start: String,
    pub schedule_end: String,
    /// Extra stretches of the day beside the main hours ("Add hours").
    pub more_hours: Vec<(String, String)>,
    /// Checked days, indexed Sunday = 0. None checked means every day.
    pub days: [bool; 7],
    pub metered_only: bool,
    pub network_names: String,
    pub group_name: String,
    pub note: String,
    pub traffic_scope: TrafficScope,
    pub skip_pc_limit: bool,
    pub limit_each_process: bool,
    pub limit_each_connection: bool,
    pub include_children: bool,
    pub port_filter: String,
    pub enabled: bool,
    pub has_quota: bool,
    pub quota_megabytes: String,
    pub quota_period: QuotaPeriod,
    pub quota_action: QuotaAction,
    pub throttle_kbps: String,
}

impl Default for RuleDraft {
    fn default() -> Self {
        Self {
            name: String::new(),
            process_name: String::new(),
            process_path: String::new(),
            service_name: String::new(),
            action: RuleAction::Limit,
            traffic_priority: TrafficPriority::Normal,
            download_kbps: "0".into(),
            upload_kbps: "0".into(),
            rate_unit: RateDisplayUnit::BytesPerSecond,
            schedule_start: String::new(),
            schedule_end: String::new(),
            more_hours: Vec::new(),
            days: [false; 7],
            metered_only: false,
            network_names: String::new(),
            group_name: String::new(),
            note: String::new(),
            traffic_scope: TrafficScope::All,
            skip_pc_limit: false,
            limit_each_process: false,
            limit_each_connection: false,
            include_children: false,
            port_filter: String::new(),
            enabled: true,
            has_quota: false,
            quota_megabytes: "1024".into(),
            quota_period: QuotaPeriod::Daily,
            quota_action: QuotaAction::Throttle,
            throttle_kbps: "10".into(),
        }
    }
}

impl RuleDraft {
    /// A blank draft for the chosen speed unit (`10 KB/s` or `80 Kbps` default throttle).
    pub fn new_for_unit(unit: RateDisplayUnit) -> Self {
        Self {
            rate_unit: unit,
            throttle_kbps: if unit.is_bits() { "80".into() } else { "10".into() },
            ..Default::default()
        }
    }

    pub fn from_rule(rule: &BandwidthRule) -> Self {
        Self::from_rule_unit(rule, RateDisplayUnit::BytesPerSecond)
    }

    pub fn from_rule_unit(rule: &BandwidthRule, unit: RateDisplayUnit) -> Self {
        let mut draft = RuleDraft {
            name: rule.name.clone(),
            process_name: rule.process_name.clone().unwrap_or_default(),
            process_path: rule.process_path.clone().unwrap_or_default(),
            service_name: rule.service_name.clone().unwrap_or_default(),
            action: rule.action,
            traffic_priority: rule.traffic_priority,
            rate_unit: unit,
            // Show what the engine applies: a direction the rule leaves out isn't limited.
            download_kbps: speed::limit_box_text(
                if rule.direction == RuleDirection::Upload { 0 } else { rule.download_bytes_per_second },
                unit,
            ),
            upload_kbps: speed::limit_box_text(
                if rule.direction == RuleDirection::Download { 0 } else { rule.upload_bytes_per_second },
                unit,
            ),
            schedule_start: rule.schedule.as_ref().and_then(|s| s.start_time).map(format_time).unwrap_or_default(),
            schedule_end: rule.schedule.as_ref().and_then(|s| s.end_time).map(format_time).unwrap_or_default(),
            more_hours: rule
                .schedule
                .as_ref()
                .and_then(|s| s.more_hours.clone())
                .unwrap_or_default()
                .into_iter()
                .map(|h| {
                    (
                        h.start_time.map(format_time).unwrap_or_default(),
                        h.end_time.map(format_time).unwrap_or_default(),
                    )
                })
                .collect(),
            metered_only: rule.metered_only,
            network_names: rule.network_names.clone().unwrap_or_default().join("\n"),
            group_name: rule.group_name.clone().unwrap_or_default(),
            note: rule.note.clone().unwrap_or_default(),
            traffic_scope: rule.traffic_scope,
            skip_pc_limit: rule.skip_pc_limit,
            limit_each_process: rule.limit_each_process,
            limit_each_connection: rule.limit_each_connection,
            include_children: rule.include_children,
            port_filter: rule.remote_port_filter.as_ref().map(|p| p.text().to_string()).unwrap_or_default(),
            enabled: rule.enabled,
            has_quota: rule.quota.is_some(),
            throttle_kbps: if unit.is_bits() { "80".into() } else { "10".into() },
            ..RuleDraft::default()
        };
        if let Some(schedule) = &rule.schedule {
            for day in schedule.active_days.clone().unwrap_or_default() {
                draft.days[day_index(day)] = true;
            }
        }
        if let Some(quota) = &rule.quota {
            draft.quota_megabytes = speed::format_data_size(quota.limit_bytes);
            draft.quota_period = quota.period;
            draft.quota_action = quota.on_exceeded;
            if quota.throttle_bytes_per_second > 0 {
                draft.throttle_kbps = speed::limit_box_text(quota.throttle_bytes_per_second, unit);
            }
        }
        draft
    }

    /// The program only runs other apps (Java, Python, Node.js, .NET, PowerShell, WebView2), so
    /// its processes always get the whole limit: the box is ticked and can't be changed.
    pub fn forces_each_process(&self) -> bool {
        let path = self.process_path.trim().trim_matches('"');
        !self.process_name.trim().is_empty()
            && self.service_name.trim().is_empty()
            && is_host_program(&self.process_name, if path.is_empty() { None } else { Some(path) })
            || (!path.is_empty() && self.service_name.trim().is_empty() && is_host_program("", Some(path)))
    }

    /// Whether this rule can cover the programs its program starts (not a service, not a shell program).
    pub fn can_include_children(&self) -> bool {
        let temp = BandwidthRule {
            process_name: Some(self.process_name.trim().to_string()),
            process_path: Some(self.process_path.trim().trim_matches('"').to_string()),
            service_name: if self.service_name.trim().is_empty() { None } else { Some(self.service_name.trim().to_string()) },
            ..BandwidthRule::default()
        };
        temp.can_include_children()
    }

    /// Checks the fields and builds the rule, starting from `original` when editing.
    pub fn build(&self, original: Option<&BandwidthRule>) -> Result<BandwidthRule, (&'static str, DraftField)> {
        let mut rule = original.cloned().unwrap_or_default();
        let process_name = self.process_name.trim().to_string();
        // Explorer's "Copy as path" wraps the path in quotes.
        let process_path = self.process_path.trim().trim_matches('"').trim().to_string();
        let service_name = self.service_name.trim().to_string();
        if process_name.is_empty() && process_path.is_empty() && service_name.is_empty() {
            return Err(("RuleEditor_NeedTarget", DraftField::Target));
        }
        if !service_name.is_empty() && (!process_name.is_empty() || !process_path.is_empty()) {
            return Err(("RuleEditor_ServiceAlone", DraftField::Service));
        }
        if self.note.chars().count() > BandwidthRule::MAX_NOTE_LENGTH {
            return Err(("RuleEditor_NoteTooLong", DraftField::Note));
        }

        rule.name = self.name.trim().to_string();
        rule.process_name = if process_name.is_empty() { None } else { Some(process_name) };
        rule.process_path = if process_path.is_empty() { None } else { Some(process_path) };
        rule.service_name = if service_name.is_empty() { None } else { Some(service_name) };
        // A rule on svchost by name or path never matches; one saved like that before service rules
        // existed can still be edited and turned off.
        let was_service_host = original.is_some_and(|r| r.targets_service_host());
        if rule.targets_service_host() && !was_service_host {
            return Err(("RuleEditor_UseService", DraftField::Service));
        }
        rule.action = self.action;
        rule.traffic_priority = if self.action == RuleAction::Block {
            TrafficPriority::Normal
        } else {
            self.traffic_priority
        };
        rule.enabled = self.enabled;
        let group = self.group_name.trim();
        rule.group_name = if group.is_empty() { None } else { Some(group.to_string()) };
        rule.note = Some(self.note.clone());
        rule.normalize_note();
        rule.metered_only = self.metered_only;
        rule.traffic_scope = self.traffic_scope;
        rule.skip_pc_limit = self.skip_pc_limit && self.action != RuleAction::Block;
        let each_process = self.limit_each_process || self.forces_each_process();
        let limit_action = self.action == RuleAction::Limit || original.is_some_and(|o| o.action == RuleAction::Limit);
        rule.limit_each_process = each_process && limit_action;
        rule.limit_each_connection = self.limit_each_connection && limit_action;
        rule.include_children = self.include_children && rule.can_include_children();
        let networks = network_lines(&self.network_names);
        rule.network_names = if networks.is_empty() { None } else { Some(networks) };

        // Remote port filter as typed: one port, a range or a list.
        let port_text = self.port_filter.trim();
        if port_text.is_empty() {
            rule.remote_port_filter = None;
        } else {
            let parsed = PortFilter::parse(port_text);
            if parsed.problem() != PortFilterProblem::None {
                let key = match parsed.problem() {
                    PortFilterProblem::Missing => "RuleEditor_PortMissing",
                    PortFilterProblem::OutOfRange => "RuleEditor_PortOutOfRange",
                    PortFilterProblem::Backwards => "RuleEditor_PortBackwards",
                    PortFilterProblem::NotAPort | PortFilterProblem::None => "RuleEditor_BadPort",
                };
                return Err((key, DraftField::Port));
            }
            rule.remote_port_filter = Some(parsed);
        }

        if self.action == RuleAction::Limit {
            let original_down = match original {
                Some(o) if o.direction != RuleDirection::Upload => o.download_bytes_per_second,
                _ => 0,
            };
            let original_up = match original {
                Some(o) if o.direction != RuleDirection::Download => o.upload_bytes_per_second,
                _ => 0,
            };
            let down = speed::try_bytes(&self.download_kbps, self.rate_unit, original_down)
                .ok_or(("RuleEditor_BadNumber", DraftField::Download))?;
            let up = speed::try_bytes(&self.upload_kbps, self.rate_unit, original_up)
                .ok_or(("RuleEditor_BadNumber", DraftField::Upload))?;
            // With a data cap, no speed limit is fine: the rule only acts once the cap runs out.
            if down == 0 && up == 0 && !self.has_quota {
                return Err(("RuleEditor_NeedLimit", DraftField::Download));
            }
            rule.direction = RuleDirection::Both;
            rule.download_bytes_per_second = down;
            rule.upload_bytes_per_second = up;
        }

        let old_schedule = original.and_then(|o| o.schedule.as_ref());
        let old_start = old_schedule.and_then(|s| s.start_time);
        let old_end = old_schedule.and_then(|s| s.end_time);
        let start_time = read_time(&self.schedule_start, old_start)
            .ok_or(("RuleEditor_BadTime", DraftField::Start))?;
        let end_time = read_time(&self.schedule_end, old_end)
            .ok_or(("RuleEditor_BadTime", DraftField::End))?;
        let mut more_hours: Vec<ScheduleHours> = Vec::new();
        for (idx, (from_text, to_text)) in self.more_hours.iter().enumerate() {
            if from_text.trim().is_empty() && to_text.trim().is_empty() {
                continue;
            }
            let old_more = old_schedule.and_then(|s| s.more_hours.as_ref()).and_then(|list| list.get(idx));
            let from = read_time(from_text, old_more.and_then(|h| h.start_time))
                .ok_or(("RuleEditor_BadTime", DraftField::MoreHours))?;
            let to = read_time(to_text, old_more.and_then(|h| h.end_time))
                .ok_or(("RuleEditor_BadTime", DraftField::MoreHours))?;
            match (from, to) {
                (Some(from), Some(to)) => more_hours.push(ScheduleHours { start_time: Some(from), end_time: Some(to) }),
                _ => return Err(("RuleEditor_BadTime", DraftField::MoreHours)),
            }
        }
        // A time window needs both ends. A lone time the rule already had is left as it was.
        if start_time.is_some() != end_time.is_some()
            && (start_time != old_start || end_time != old_end || !more_hours.is_empty())
        {
            return Err((
                "RuleEditor_BadTime",
                if start_time.is_none() { DraftField::Start } else { DraftField::End },
            ));
        }
        // The first hours were emptied, so the next ones take their place.
        let (start_time, end_time) = if start_time.is_none() && !more_hours.is_empty() {
            let first = more_hours.remove(0);
            (first.start_time, first.end_time)
        } else {
            (start_time, end_time)
        };
        let days: Vec<DayOfWeek> = (0..7)
            .filter(|i| self.days[*i])
            .map(|i| day_from_index(i as i32))
            .collect();
        rule.schedule = if start_time.is_none() && end_time.is_none() && days.is_empty() {
            None
        } else {
            Some(RuleSchedule {
                start_time,
                end_time,
                more_hours: if more_hours.is_empty() { None } else { Some(more_hours) },
                active_days: if days.is_empty() { None } else { Some(days) },
            })
        };

        if !self.has_quota {
            rule.quota = None;
            return Ok(rule);
        }

        let old_quota = original.and_then(|o| o.quota.as_ref());
        let quota_bytes = speed::try_data_size(&self.quota_megabytes, old_quota.map(|q| q.limit_bytes).unwrap_or(0))
            .filter(|v| *v != 0)
            .ok_or(("RuleEditor_NeedQuota", DraftField::Quota))?;
        let mut throttle = old_quota.map(|q| q.throttle_bytes_per_second).unwrap_or(DEFAULT_THROTTLE_BYTES_PER_SECOND);
        if self.quota_action == QuotaAction::Throttle {
            throttle = speed::try_bytes(&self.throttle_kbps, self.rate_unit, throttle)
                .filter(|v| *v != 0)
                .ok_or((
                    if self.rate_unit.is_bits() { "RuleEditor_NeedThrottleBits" } else { "RuleEditor_NeedThrottle" },
                    DraftField::Throttle,
                ))?;
        }
        rule.quota = Some(QuotaConfig {
            limit_bytes: quota_bytes,
            period: self.quota_period,
            on_exceeded: self.quota_action,
            throttle_bytes_per_second: throttle,
            warning_percent: old_quota.map(|q| q.warning_percent).unwrap_or(DEFAULT_WARNING_PERCENT),
            reset_day: old_quota.map(|q| q.reset_day).unwrap_or(1),
        });
        Ok(rule)
    }
}

/// The names in the networks box: one a line, trimmed, blanks and repeats left out.
pub fn network_lines(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.split(['\r', '\n']) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !out.iter().any(|existing| existing.eq_ignore_ascii_case(trimmed)) {
            out.push(trimmed.to_string());
        }
    }
    out
}

/// The networks box with `names` added under what's there, less the names it has.
pub fn add_networks(text: &str, names: &[String]) -> String {
    let mut lines = network_lines(text);
    for name in names {
        let trimmed = name.trim();
        if !trimmed.is_empty() && !lines.iter().any(|l| l.eq_ignore_ascii_case(trimmed)) {
            lines.push(trimmed.to_string());
        }
    }
    lines.join("\n")
}

/// Hours and minutes, plus seconds when the time has any.
pub fn format_time(time: TimeOfDay) -> String {
    let t = time.0;
    if t.second() == 0 && t.nanosecond() == 0 {
        t.format("%H:%M").to_string()
    } else {
        t.format("%H:%M:%S").to_string()
    }
}

/// Reads a time, or none from an empty field. Text that still reads as `original` keeps it exactly.
fn read_time(text: &str, original: Option<TimeOfDay>) -> Option<Option<TimeOfDay>> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Some(None);
    }
    if let Some(kept) = original {
        if trimmed == format_time(kept) {
            return Some(Some(kept));
        }
    }
    let parsed = chrono::NaiveTime::parse_from_str(trimmed, "%H:%M")
        .or_else(|_| chrono::NaiveTime::parse_from_str(trimmed, "%H:%M:%S"))
        .ok()?;
    Some(Some(TimeOfDay(parsed)))
}

pub fn day_index(day: DayOfWeek) -> usize {
    match day {
        DayOfWeek::Sunday => 0,
        DayOfWeek::Monday => 1,
        DayOfWeek::Tuesday => 2,
        DayOfWeek::Wednesday => 3,
        DayOfWeek::Thursday => 4,
        DayOfWeek::Friday => 5,
        DayOfWeek::Saturday => 6,
    }
}

pub fn day_from_index(index: i32) -> DayOfWeek {
    match index {
        0 => DayOfWeek::Sunday,
        1 => DayOfWeek::Monday,
        2 => DayOfWeek::Tuesday,
        3 => DayOfWeek::Wednesday,
        4 => DayOfWeek::Thursday,
        5 => DayOfWeek::Friday,
        _ => DayOfWeek::Saturday,
    }
}

/// Sunday-first short day names.
pub fn day_name(lang: Lang, index: usize) -> &'static str {
    const EN: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const ES: [&str; 7] = ["Dom", "Lun", "Mar", "Mié", "Jue", "Vie", "Sáb"];
    const ZH: [&str; 7] = ["周日", "周一", "周二", "周三", "周四", "周五", "周六"];
    match lang {
        Lang::En => EN[index % 7],
        Lang::Es => ES[index % 7],
        Lang::Zh => ZH[index % 7],
    }
}

// ---------------------------------------------------------------------------------------------
// Alert editor draft
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct AlertDraft {
    pub name: String,
    pub process_name: String,
    pub process_path: String,
    pub direction: RuleDirection,
    pub threshold_kbps: String,
    pub rate_unit: RateDisplayUnit,
    pub cooldown_minutes: String,
    pub enabled: bool,
}

impl Default for AlertDraft {
    fn default() -> Self {
        Self {
            name: String::new(),
            process_name: String::new(),
            process_path: String::new(),
            direction: RuleDirection::Both,
            threshold_kbps: "1024".into(),
            rate_unit: RateDisplayUnit::BytesPerSecond,
            cooldown_minutes: "5".into(),
            enabled: true,
        }
    }
}

impl AlertDraft {
    pub fn new_for_unit(unit: RateDisplayUnit) -> Self {
        Self {
            rate_unit: unit,
            threshold_kbps: if unit.is_bits() { "8000".into() } else { "1024".into() },
            ..Default::default()
        }
    }

    pub fn from_alert(alert: &BandwidthAlertRule) -> Self {
        Self::from_alert_unit(alert, RateDisplayUnit::BytesPerSecond)
    }

    pub fn from_alert_unit(alert: &BandwidthAlertRule, unit: RateDisplayUnit) -> Self {
        Self {
            name: alert.name.clone(),
            process_name: alert.process_name.clone().unwrap_or_default(),
            process_path: alert.process_path.clone().unwrap_or_default(),
            direction: alert.direction,
            threshold_kbps: speed::limit_box_text(alert.threshold_bytes_per_second, unit),
            rate_unit: unit,
            cooldown_minutes: format::units(alert.cooldown_seconds as i64, 60).to_string(),
            enabled: alert.enabled,
        }
    }

    /// Builds the alert, or returns the resource key saying what's wrong.
    pub fn build(&self, original: Option<&BandwidthAlertRule>) -> Result<BandwidthAlertRule, &'static str> {
        let threshold = speed::try_bytes(
            &self.threshold_kbps,
            self.rate_unit,
            original.map(|a| a.threshold_bytes_per_second).unwrap_or(0),
        )
        .filter(|v| *v != 0)
        .ok_or("AlertEditor_NeedThreshold")?;
        let cooldown = format::try_bytes(
            &self.cooldown_minutes,
            60,
            original.map(|a| a.cooldown_seconds as i64).unwrap_or(0),
        )
        .filter(|v| *v <= i32::MAX as i64)
        .ok_or("RuleEditor_BadNumber")?;
        let process_name = self.process_name.trim().to_string();
        let process_path = self.process_path.trim().trim_matches('"').trim().to_string();
        Ok(BandwidthAlertRule {
            id: original.map(|a| a.id).unwrap_or_else(uuid::Uuid::new_v4),
            name: self.name.trim().to_string(),
            enabled: self.enabled,
            process_name: if process_name.is_empty() { None } else { Some(process_name) },
            process_path: if process_path.is_empty() { None } else { Some(process_path) },
            direction: self.direction,
            threshold_bytes_per_second: threshold,
            cooldown_seconds: cooldown as i32,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Rules list display helpers
// ---------------------------------------------------------------------------------------------

/// The part of a QUOTAS reply the rules list shows.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct QuotaState {
    pub rule_id: uuid::Uuid,
    pub process_name: String,
    pub process_path: Option<String>,
    pub service_name: Option<String>,
    pub limit_bytes: i64,
    pub used_bytes: i64,
    pub baseline_bytes: i64,
    pub period: QuotaPeriod,
    pub action: QuotaAction,
    pub warning_percent: i32,
    pub is_exceeded: bool,
}

/// The program or service a rule targets, for messages and the list.
pub fn target_of(lang: Lang, rule: &BandwidthRule) -> String {
    if let Some(service) = &rule.service_name {
        return tr(lang, "Rules_ServiceTarget", &[service]);
    }
    rule.process_path
        .clone()
        .or_else(|| rule.process_name.clone())
        .unwrap_or_default()
}

/// The rates a Limit rule holds the app to, in the directions it limits.
pub fn limit_of(lang: Lang, rule: &BandwidthRule) -> String {
    limit_of_unit(lang, rule, RateDisplayUnit::BytesPerSecond)
}

pub fn limit_of_unit(lang: Lang, rule: &BandwidthRule, unit: RateDisplayUnit) -> String {
    let down = if rule.direction == RuleDirection::Upload { 0 } else { rule.download_bytes_per_second };
    let up = if rule.direction == RuleDirection::Download { 0 } else { rule.upload_bytes_per_second };
    let mut parts: Vec<String> = Vec::new();
    if down > 0 {
        parts.push(format!("↓ {}", speed::format_rate(down, unit)));
    }
    if up > 0 {
        parts.push(format!("↑ {}", speed::format_rate(up, unit)));
    }
    if parts.is_empty() {
        text(lang, "Limit_None")
    } else {
        parts.join("   ")
    }
}

/// The priority's name in the language shown.
pub fn priority_name(lang: Lang, priority: TrafficPriority) -> String {
    text(
        lang,
        match priority {
            TrafficPriority::Low => "Priority_Low",
            TrafficPriority::High => "Priority_High",
            TrafficPriority::Normal => "Priority_Normal",
        },
    )
}

/// The Limit column: a Limit rule's rates, then the priority when it isn't Normal.
pub fn limit_and_priority_of(lang: Lang, rule: &BandwidthRule) -> String {
    limit_and_priority_of_unit(lang, rule, RateDisplayUnit::BytesPerSecond)
}

pub fn limit_and_priority_of_unit(lang: Lang, rule: &BandwidthRule, unit: RateDisplayUnit) -> String {
    let mut parts: Vec<String> = Vec::new();
    if rule.action == RuleAction::Limit {
        parts.push(limit_of_unit(lang, rule, unit));
    }
    if rule.action != RuleAction::Block && rule.traffic_priority != TrafficPriority::Normal {
        parts.push(tr(lang, "Rules_PriorityNote", &[&priority_name(lang, rule.traffic_priority)]));
    }
    parts.join(" · ")
}

/// Whether a rule had an end time that has already passed.
pub fn is_expired(rule: &BandwidthRule, now: chrono::DateTime<chrono::Utc>) -> bool {
    rule.active_until.is_some_and(|until| until <= now)
}

/// The State column: Expired for a rule whose time has run out, else On/Off.
pub fn state_of_rule(lang: Lang, rule: &BandwidthRule, now: chrono::DateTime<chrono::Utc>) -> String {
    if is_expired(rule, now) {
        text(lang, "Rules_Expired")
    } else {
        state_of(lang, rule.enabled)
    }
}

/// The traffic side a rule covers: empty for all traffic, else Internet only / local network only.
pub fn scope_of(lang: Lang, rule: &BandwidthRule) -> String {
    match rule.traffic_scope {
        TrafficScope::All => String::new(),
        TrafficScope::Internet => text(lang, "Rules_ScopeInternet"),
        TrafficScope::Local => text(lang, "Rules_ScopeLocal"),
    }
}

/// The remote port filter as shown in the list, empty when there is none.
pub fn port_of(rule: &BandwidthRule) -> String {
    rule.remote_port_filter.as_ref().map(|p| p.text().to_string()).unwrap_or_default()
}

/// Short hints for the Program column (scope, port filter, each-process/skip-PC notes).
pub fn rule_hints(lang: Lang, rule: &BandwidthRule) -> Vec<String> {
    let mut hints: Vec<String> = Vec::new();
    let scope = scope_of(lang, rule);
    if !scope.is_empty() {
        hints.push(scope);
    }
    let ports = port_of(rule);
    if !ports.is_empty() {
        hints.push(tr(lang, "Rules_PortHintShort", &[&ports]));
    }
    if rule.skip_pc_limit {
        hints.push(text(lang, "Rules_SkipPcHintShort"));
    }
    if rule.limit_each_process || rule.action == RuleAction::Limit && rule_in_host(rule) {
        hints.push(text(lang, "Rules_EachProcessHintShort"));
    }
    if rule.limit_each_connection {
        hints.push(text(lang, "Rules_EachConnectionHintShort"));
    }
    if rule.include_children {
        hints.push(text(lang, "Rules_IncludeChildrenHintShort"));
    }
    hints
}

fn rule_in_host(rule: &BandwidthRule) -> bool {
    if rule.service_name.is_some() {
        return false;
    }
    let path = rule.process_path.as_deref();
    rule.process_name.as_deref().is_some_and(|n| is_host_program(n, path))
        || path.is_some_and(|p| is_host_program("", Some(p)))
}

pub fn action_name(lang: Lang, action: RuleAction) -> String {
    text(
        lang,
        match action {
            RuleAction::Block => "Rules_ActionBlock",
            RuleAction::Allow => "Rules_ActionAllow",
            RuleAction::Limit => "Rules_ActionLimit",
        },
    )
}

pub fn direction_name(lang: Lang, direction: RuleDirection) -> String {
    text(
        lang,
        match direction {
            RuleDirection::Download => "Alerts_Download",
            RuleDirection::Upload => "Alerts_Upload",
            RuleDirection::Both => "Alerts_Both",
        },
    )
}

/// The days in week order, with three or more in a row shortened to a range.
fn days_of(lang: Lang, days: &[DayOfWeek]) -> String {
    let has = |i: usize| days.iter().any(|d| day_index(*d) == i);
    let mut parts: Vec<String> = Vec::new();
    let mut i = 0;
    while i < 7 {
        if !has(i) {
            i += 1;
            continue;
        }
        let mut last = i;
        while last + 1 < 7 && has(last + 1) {
            last += 1;
        }
        if last - i >= 2 {
            parts.push(tr(lang, "Rules_TimeRange", &[day_name(lang, i), day_name(lang, last)]));
        } else {
            for k in i..=last {
                parts.push(day_name(lang, k).to_string());
            }
        }
        i = last + 1;
    }
    parts.join(", ")
}

/// The Schedule column.
pub fn schedule_of(lang: Lang, schedule: Option<&RuleSchedule>) -> String {
    let Some(schedule) = schedule else {
        return text(lang, "Rules_Always");
    };
    let has_times = schedule.start_time.is_some() && schedule.end_time.is_some();
    let days = schedule.active_days.clone().unwrap_or_default();
    // The engine only uses a time window with both ends, so a lone time still means always.
    if !has_times && days.is_empty() {
        return text(lang, "Rules_Always");
    }
    let mut parts: Vec<String> = Vec::new();
    if let (Some(start), Some(end)) = (schedule.start_time, schedule.end_time) {
        parts.push(tr(lang, "Rules_TimeRange", &[&format_time(start), &format_time(end)]));
    }
    for hours in schedule.more_hours.iter().flatten() {
        if let (Some(start), Some(end)) = (hours.start_time, hours.end_time) {
            parts.push(tr(lang, "Rules_TimeRange", &[&format_time(start), &format_time(end)]));
        }
    }
    if !days.is_empty() {
        parts.push(days_of(lang, &days));
    }
    parts.join(", ")
}

/// The Network column: empty for any network, else metered / network names.
pub fn network_of(lang: Lang, rule: &BandwidthRule) -> String {
    let names = rule.network_names.clone().unwrap_or_default();
    if names.is_empty() {
        return if rule.metered_only { text(lang, "Rules_MeteredOnly") } else { String::new() };
    }
    let joined = names.join(", ");
    tr(
        lang,
        if rule.metered_only { "Rules_MeteredOnNetworks" } else { "Rules_OnNetworks" },
        &[&joined],
    )
}

/// The Data cap column.
pub fn quota_of(lang: Lang, quota: Option<&QuotaConfig>, usage: Option<&QuotaState>) -> String {
    let Some(quota) = quota else {
        return String::new();
    };
    let used = usage.map(|u| u.used_bytes).unwrap_or(0);
    let key = match quota.period {
        QuotaPeriod::Weekly => "Rules_QuotaWeekly",
        QuotaPeriod::Monthly => "Rules_QuotaMonthly",
        QuotaPeriod::Daily => "Rules_QuotaDaily",
    };
    let mut s = tr(
        lang,
        key,
        &[&onl_core::format_bytes(used), &onl_core::format_bytes(quota.limit_bytes)],
    );
    if usage.is_some_and(|u| u.is_exceeded) {
        s.push(' ');
        s.push_str(&text(lang, "Rules_QuotaUsedUp"));
    }
    s
}

/// Whether a rule names an exact program file that isn't on disk anymore (uninstalled or moved).
/// Service rules, name-only rules and wildcard paths can't tell, so they're not missing.
pub fn program_not_found(rule: &BandwidthRule) -> bool {
    if rule.service_name.is_some() {
        return false;
    }
    let Some(path) = rule.process_path.as_deref().map(str::trim).filter(|p| !p.is_empty()) else {
        return false;
    };
    if path.contains('*') || path.contains('?') {
        return false;
    }
    !std::path::Path::new(path).exists()
}

pub fn state_of(lang: Lang, enabled: bool) -> String {
    text(lang, if enabled { "Rules_On" } else { "Rules_Off" })
}

/// Alert display name: its name, the program it watches, or "Every app".
pub fn alert_name(lang: Lang, alert: &BandwidthAlertRule) -> String {
    if !alert.name.is_empty() {
        alert.name.clone()
    } else if let Some(name) = &alert.process_name {
        name.clone()
    } else if let Some(path) = &alert.process_path {
        path.clone()
    } else {
        text(lang, "Alerts_EveryApp")
    }
}

pub fn alert_target(lang: Lang, alert: &BandwidthAlertRule) -> String {
    alert
        .process_path
        .clone()
        .or_else(|| alert.process_name.clone())
        .unwrap_or_else(|| text(lang, "Alerts_EveryApp"))
}

pub fn alert_cooldown(lang: Lang, seconds: i32) -> String {
    tr(lang, "Alerts_CooldownMinutes", &[&format::units(seconds as i64, 60).to_string()])
}

/// Whether a rule matches the Rules tab filter box: part of its program or service, name, group,
/// profile, action, state, schedule, data cap or note. `needle` is already trimmed and lowercase.
pub fn matches_rule_filter(lang: Lang, rule: &BandwidthRule, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let fields = [
        target_of(lang, rule),
        rule.name.clone(),
        rule.group_name.clone().unwrap_or_default(),
        rule.profile_name.clone().unwrap_or_default(),
        rule.note.clone().unwrap_or_default(),
        action_name(lang, rule.action),
        state_of(lang, rule.enabled),
        schedule_of(lang, rule.schedule.as_ref()),
        queue_period_text(lang, rule),
        rule.process_name.clone().unwrap_or_default(),
        rule.process_path.clone().unwrap_or_default(),
        rule.service_name.clone().unwrap_or_default(),
        rule.dns_domain_filter.clone().unwrap_or_default(),
        rule.remote_address_filter.clone().unwrap_or_default(),
        rule.remote_port_filter.as_ref().map(|p| p.text().to_string()).unwrap_or_default(),
        scope_of(lang, rule),
        if is_expired(rule, chrono::Utc::now()) { text(lang, "Rules_Expired") } else { String::new() },
    ];
    fields
        .iter()
        .any(|field| field.to_lowercase().contains(needle))
        || (rule.enabled && "on".contains(needle))
        || (!rule.enabled && "off".contains(needle))
}

fn queue_period_text(lang: Lang, rule: &BandwidthRule) -> String {
    match rule.quota.as_ref() {
        Some(quota) => quota_of(lang, Some(quota), None),
        None => String::new(),
    }
}

/// Sorts rules the way the Rules tab lists them: by target, then by name.
pub fn sort_rules_for_display(lang: Lang, rules: &mut [BandwidthRule]) {
    rules.sort_by(|a, b| {
        let ta = target_of(lang, a).to_lowercase();
        let tb = target_of(lang, b).to_lowercase();
        ta.cmp(&tb).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
}

/// Sorts alerts by their display name.
pub fn sort_alerts_for_display(lang: Lang, alerts: &mut [BandwidthAlertRule]) {
    alerts.sort_by(|a, b| alert_name(lang, a).to_lowercase().cmp(&alert_name(lang, b).to_lowercase()));
}

/// The rules in an import file: an exported list, or the service's own rules file wrapped as
/// `{"version":1,"rules":[...]}`. Every entry must be a JSON object.
pub fn parse_import(text: &str) -> Result<Vec<serde_json::Value>, &'static str> {
    let trimmed = text.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err("Rules_ImportNotList");
    }
    let value: serde_json::Value = serde_json::from_str(trimmed).map_err(|_| "Rules_ImportNotList")?;
    let list = match value {
        serde_json::Value::Array(items) => Some(items),
        serde_json::Value::Object(mut obj) => match obj.remove("rules") {
            Some(serde_json::Value::Array(items)) => Some(items),
            _ => None,
        },
        _ => None,
    };
    let list = list.ok_or("Rules_ImportNotList")?;
    if list.iter().any(|item| !item.is_object()) {
        return Err("Rules_ImportNotList");
    }
    Ok(list)
}

// ---------------------------------------------------------------------------------------------
// Collapsible section summaries (what's set in a section while it's closed)
// ---------------------------------------------------------------------------------------------

fn join_summary(parts: &[String], when_empty: &str) -> String {
    let used: Vec<&str> = parts.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    if used.is_empty() {
        when_empty.to_string()
    } else {
        used.join(" · ")
    }
}

fn hours_summary(lang: Lang, start: &str, end: &str) -> String {
    let start = start.trim();
    let end = end.trim();
    if !start.is_empty() && !end.is_empty() {
        tr(lang, "Rules_TimeRange", &[start, end])
    } else {
        format!("{start}{end}")
    }
}

pub fn schedule_summary(lang: Lang, draft: &RuleDraft) -> String {
    let mut parts: Vec<String> = Vec::new();
    let main = hours_summary(lang, &draft.schedule_start, &draft.schedule_end);
    if !main.is_empty() {
        parts.push(main);
    }
    for (from, to) in &draft.more_hours {
        let range = hours_summary(lang, from, to);
        if !range.is_empty() {
            parts.push(range);
        }
    }
    let days: Vec<DayOfWeek> = (0..7).filter(|i| draft.days[*i]).map(|i| day_from_index(i as i32)).collect();
    if !days.is_empty() {
        parts.push(days_of(lang, &days));
    }
    join_summary(&parts, &text(lang, "Rules_Always"))
}

pub fn connections_summary(lang: Lang, draft: &RuleDraft) -> String {
    let mut parts: Vec<String> = Vec::new();
    match draft.traffic_scope {
        TrafficScope::All => {}
        TrafficScope::Internet => parts.push(text(lang, "RuleEditor_ScopeInternet")),
        TrafficScope::Local => parts.push(text(lang, "RuleEditor_ScopeLocal")),
    }
    let ports = draft.port_filter.trim();
    if !ports.is_empty() {
        parts.push(tr(lang, "Rules_PortHintShort", &[ports]));
    }
    join_summary(&parts, &text(lang, "RuleEditor_AllConnections"))
}

pub fn networks_summary(lang: Lang, draft: &RuleDraft) -> String {
    let mut parts: Vec<String> = Vec::new();
    if draft.metered_only {
        parts.push(text(lang, "Rules_MeteredOnly"));
    }
    for name in network_lines(&draft.network_names) {
        parts.push(name);
    }
    join_summary(&parts, &text(lang, "RuleEditor_AnyNetwork"))
}

pub fn data_cap_summary(lang: Lang, draft: &RuleDraft) -> String {
    if !draft.has_quota {
        return text(lang, "RuleEditor_NoCap");
    }
    let period = text(
        lang,
        match draft.quota_period {
            QuotaPeriod::Daily => "RuleEditor_PeriodDaily",
            QuotaPeriod::Weekly => "RuleEditor_PeriodWeekly",
            QuotaPeriod::Monthly => "RuleEditor_PeriodMonthly",
        },
    );
    format!("{} {period}", draft.quota_megabytes.trim())
}

pub fn grouping_summary(lang: Lang, draft: &RuleDraft) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !draft.name.trim().is_empty() {
        parts.push(draft.name.trim().to_string());
    }
    if !draft.group_name.trim().is_empty() {
        parts.push(draft.group_name.trim().to_string());
    }
    let note = draft.note.trim();
    if !note.is_empty() {
        let line = note.lines().next().unwrap_or("").trim();
        let short: String = if line.chars().count() > 32 {
            let mut s: String = line.chars().take(31).collect();
            s.push('…');
            s
        } else {
            line.to_string()
        };
        parts.push(short);
    }
    join_summary(&parts, &text(lang, "RuleEditor_NotSet"))
}

/// Formats the "The service turned that down: {0}" message.
pub fn service_error(lang: Lang, error: &str) -> String {
    tr(lang, "Rules_ServiceError", &[error])
}

/// The error a reply carries, worded for the user: no reply means the service isn't reachable,
/// and `{"error":"..."}` is the service turning the request down. `None` when the reply is not an error.
pub fn error_of(lang: Lang, reply: Option<&str>) -> Option<String> {
    let Some(reply) = reply else {
        return Some(text(lang, "Rules_NoService"));
    };
    crate::pipe_client::error_of(Some(reply)).map(|e| service_error(lang, &e))
}

/// What went wrong with a change, or `None` when the service said `{"ok":true}`. A reply that is
/// neither counts as the change not going through.
pub fn write_error_of(lang: Lang, reply: Option<&str>) -> Option<String> {
    if let Some(error) = error_of(lang, reply) {
        return Some(error);
    }
    match reply {
        Some(r) if crate::pipe_client::is_ok(r) => None,
        _ => Some(text(lang, "Rules_NoService")),
    }
}

/// Formats a list of names for messages, dropping case-insensitive repeats.
pub fn join_names<I: IntoIterator<Item = String>>(names: I) -> String {
    let mut out: Vec<String> = Vec::new();
    for name in names {
        if !out.iter().any(|n| n.eq_ignore_ascii_case(&name)) {
            out.push(name);
        }
    }
    out.join(", ")
}

/// A message that is localized when it is displayed: a resource key plus its arguments.
/// An empty key means the first argument is already final text (for example a service's own wording).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Msg {
    pub key: &'static str,
    pub args: Vec<String>,
}

impl Msg {
    pub fn new(key: &'static str, args: &[&str]) -> Self {
        Self { key, args: args.iter().map(|s| s.to_string()).collect() }
    }

    pub fn new_owned(key: &'static str, args: &[String]) -> Self {
        Self { key, args: args.to_vec() }
    }

    /// Like [`Msg::new`] but accepts any string-like arguments (owned `String`s included).
    pub fn owned<S: AsRef<str>>(key: &'static str, args: &[S]) -> Self {
        Self { key, args: args.iter().map(|s| s.as_ref().to_string()).collect() }
    }

    /// Already-worded text, shown as-is.
    pub fn new_raw(text: String) -> Self {
        Self { key: "", args: vec![text] }
    }

    pub fn resolve(&self, lang: Lang) -> String {
        if self.key.is_empty() {
            return self.args.first().cloned().unwrap_or_default();
        }
        format_owned(lang, self.key, &self.args)
    }
}

/// Formats a message key with owned arguments in the current language.
pub fn msg(lang: Lang, key: &str, args: &[String]) -> String {
    format_owned(lang, key, args)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_rule() -> BandwidthRule {
        BandwidthRule {
            process_name: Some("steam".into()),
            download_bytes_per_second: 1024 * 1024,
            ..BandwidthRule::default()
        }
    }

    #[test]
    fn draft_round_trips_and_preserves_hidden_fields() {
        let mut rule = base_rule();
        rule.remote_port_filter = Some(PortFilter::from(443));
        rule.protocol_filter = Some("TCP".into());
        rule.priority = 7;
        rule.schedule = Some(RuleSchedule {
            start_time: TimeOfDay::from_hms(22, 0, 0),
            end_time: TimeOfDay::from_hms(6, 30, 0),
            more_hours: None,
            active_days: Some(vec![DayOfWeek::Monday, DayOfWeek::Friday]),
        });
        rule.quota = Some(QuotaConfig {
            limit_bytes: 2 * 1024 * 1024 * 1024,
            period: QuotaPeriod::Weekly,
            on_exceeded: QuotaAction::Block,
            throttle_bytes_per_second: 4096,
            warning_percent: 90,
            reset_day: 1,
        });
        rule.metered_only = true;
        rule.network_names = Some(vec!["Home WiFi".into(), "Cafe".into()]);

        let draft = RuleDraft::from_rule(&rule);
        assert_eq!(draft.download_kbps, "1024");
        assert_eq!(draft.schedule_start, "22:00");
        assert_eq!(draft.schedule_end, "06:30");
        assert!(draft.days[1] && draft.days[5] && !draft.days[0]);
        assert!(draft.has_quota);
        assert_eq!(draft.quota_megabytes, "2 GiB");
        assert_eq!(draft.network_names, "Home WiFi\nCafe");

        let built = draft.build(Some(&rule)).unwrap();
        assert_eq!(built.id, rule.id);
        assert_eq!(built.remote_port_filter, Some(PortFilter::from(443)));
        assert_eq!(built.protocol_filter.as_deref(), Some("TCP"));
        assert_eq!(built.priority, 7);
        assert_eq!(built.schedule.as_ref().unwrap().start_time, TimeOfDay::from_hms(22, 0, 0));
        assert_eq!(built.quota.as_ref().unwrap().limit_bytes, 2 * 1024 * 1024 * 1024);
        assert_eq!(built.quota.as_ref().unwrap().warning_percent, 90);
        assert!(built.metered_only);
        assert_eq!(built.network_names.as_ref().unwrap().len(), 2);
    }

    #[test]
    fn draft_validates_fields_like_the_wpf_editor() {
        let mut draft = RuleDraft::default();
        assert_eq!(draft.build(None).unwrap_err(), ("RuleEditor_NeedTarget", DraftField::Target));

        draft.process_name = "steam".into();
        assert_eq!(draft.build(None).unwrap_err(), ("RuleEditor_NeedLimit", DraftField::Download));

        draft.download_kbps = "fast".into();
        assert_eq!(draft.build(None).unwrap_err(), ("RuleEditor_BadNumber", DraftField::Download));

        draft.download_kbps = "512".into();
        let rule = draft.build(None).unwrap();
        assert_eq!(rule.download_bytes_per_second, 512 * 1024);
        assert_eq!(rule.direction, RuleDirection::Both);
        assert_eq!(rule.traffic_priority, TrafficPriority::Normal);

        draft.service_name = "BITS".into();
        assert_eq!(draft.build(None).unwrap_err(), ("RuleEditor_ServiceAlone", DraftField::Service));

        draft.process_name.clear();
        let service_rule = draft.build(None).unwrap();
        assert_eq!(service_rule.service_name.as_deref(), Some("BITS"));
        assert!(service_rule.process_name.is_none());

        draft.service_name.clear();
        draft.process_name = "svchost".into();
        assert_eq!(draft.build(None).unwrap_err(), ("RuleEditor_UseService", DraftField::Service));

        // A Block rule drops the priority.
        let mut block = RuleDraft { process_name: "zoom".into(), action: RuleAction::Block, traffic_priority: TrafficPriority::High, ..RuleDraft::default() };
        assert_eq!(block.build(None).unwrap().traffic_priority, TrafficPriority::Normal);
        assert_eq!(block.build(Some(&base_rule())).unwrap().traffic_priority, TrafficPriority::Normal);
        // A Limit rule needs a speed (or a data cap); then the chosen priority is kept.
        block.action = RuleAction::Limit;
        assert_eq!(block.build(None).unwrap_err(), ("RuleEditor_NeedLimit", DraftField::Download));
        block.download_kbps = "64".into();
        assert_eq!(block.build(None).unwrap().traffic_priority, TrafficPriority::High);
    }

    #[test]
    fn draft_schedule_hours_and_quota_rules() {
        let mut draft = RuleDraft { process_name: "steam".into(), download_kbps: "100".into(), ..RuleDraft::default() };
        draft.schedule_start = "9:00".into();
        assert_eq!(draft.build(None).unwrap_err(), ("RuleEditor_BadTime", DraftField::End));
        draft.schedule_end = "17:30".into();
        draft.days[1] = true;
        let rule = draft.build(None).unwrap();
        let sched = rule.schedule.unwrap();
        assert_eq!(sched.start_time, TimeOfDay::from_hms(9, 0, 0));
        assert_eq!(sched.end_time, TimeOfDay::from_hms(17, 30, 0));
        assert_eq!(sched.active_days, Some(vec![DayOfWeek::Monday]));

        draft.schedule_start = "25:00".into();
        assert_eq!(draft.build(None).unwrap_err(), ("RuleEditor_BadTime", DraftField::Start));

        // Zero speed is allowed when there is a data cap.
        let mut capped = RuleDraft { process_name: "OneDrive".into(), download_kbps: "0".into(), upload_kbps: "0".into(), has_quota: true, quota_megabytes: "50".into(), quota_action: QuotaAction::Throttle, throttle_kbps: "64".into(), ..RuleDraft::default() };
        let rule = capped.build(None).unwrap();
        let quota = rule.quota.unwrap();
        assert_eq!(quota.limit_bytes, 50 * 1024 * 1024);
        assert_eq!(quota.throttle_bytes_per_second, 64 * 1024);
        assert_eq!(quota.warning_percent, 80);

        capped.throttle_kbps = "0".into();
        assert_eq!(capped.build(None).unwrap_err(), ("RuleEditor_NeedThrottle", DraftField::Throttle));
        // A block-on-exceeded cap doesn't need a throttle speed.
        capped.quota_action = QuotaAction::Block;
        assert!(capped.build(None).is_ok());

        capped.quota_megabytes = "0".into();
        assert_eq!(capped.build(None).unwrap_err(), ("RuleEditor_NeedQuota", DraftField::Quota));
    }

    #[test]
    fn unchanged_numbers_keep_exact_byte_values() {
        let mut rule = base_rule();
        rule.download_bytes_per_second = 1_000_000; // shows as 977 KB/s
        let draft = RuleDraft::from_rule(&rule);
        assert_eq!(draft.download_kbps, "977");
        let built = draft.build(Some(&rule)).unwrap();
        assert_eq!(built.download_bytes_per_second, 1_000_000);
        let mut edited = draft.clone();
        edited.download_kbps = "977".into();
        // Retyping the same number is indistinguishable from leaving it, so it keeps the exact value.
        assert_eq!(edited.build(Some(&rule)).unwrap().download_bytes_per_second, 1_000_000);
        edited.download_kbps = "500".into();
        assert_eq!(edited.build(Some(&rule)).unwrap().download_bytes_per_second, 512_000);
    }

    #[test]
    fn service_host_rules_saved_before_can_still_be_edited() {
        let old = BandwidthRule {
            process_name: Some("svchost".into()),
            download_bytes_per_second: 1024,
            ..BandwidthRule::default()
        };
        let draft = RuleDraft::from_rule(&old);
        assert!(draft.build(Some(&old)).is_ok());
        let mut other = draft.clone();
        other.process_path = r"C:\Temp\svchost.exe".into();
        assert!(other.build(Some(&old)).is_ok());
    }

    #[test]
    fn alert_draft_builds_and_validates() {
        let mut draft = AlertDraft::default();
        draft.threshold_kbps = "0".into();
        assert_eq!(draft.build(None).unwrap_err(), "AlertEditor_NeedThreshold");
        draft = AlertDraft { name: "Big download".into(), threshold_kbps: "2048".into(), cooldown_minutes: "10".into(), direction: RuleDirection::Download, ..AlertDraft::default() };
        let alert = draft.build(None).unwrap();
        assert_eq!(alert.threshold_bytes_per_second, 2048 * 1024);
        assert_eq!(alert.cooldown_seconds, 600);
        assert!(alert.process_name.is_none());
        assert_eq!(alert_name(Lang::En, &alert), "Big download");
        assert_eq!(alert_target(Lang::En, &alert), "Every app");
        draft.cooldown_minutes = "x".into();
        assert_eq!(draft.build(None).unwrap_err(), "RuleEditor_BadNumber");
        let round = AlertDraft::from_alert(&alert);
        assert_eq!(round.threshold_kbps, "2048");
        assert_eq!(round.cooldown_minutes, "10");
    }

    #[test]
    fn lists_import_lists_and_wrapped_files() {
        let list = r#"[{"processName":"steam","action":0}]"#;
        let wrapped = r#"{"version":1,"rules":[{"processName":"steam"},{"processName":"zoom"}]}"#;
        assert_eq!(parse_import(list).unwrap().len(), 1);
        assert_eq!(parse_import(wrapped).unwrap().len(), 2);
        assert_eq!(parse_import("[1,2]"), Err("Rules_ImportNotList"));
        assert_eq!(parse_import("{}"), Err("Rules_ImportNotList"));
        assert_eq!(parse_import("not json"), Err("Rules_ImportNotList"));
        assert_eq!(parse_import("[null]"), Err("Rules_ImportNotList"));
    }

    #[test]
    fn network_lines_trim_and_dedupe() {
        assert_eq!(network_lines(" Home WiFi \n\nCafe\nhome wifi\n"), vec!["Home WiFi", "Cafe"]);
        assert_eq!(add_networks("Home WiFi", &["Cafe".into(), " home wifi ".into(), "".into()]), "Home WiFi\nCafe");
    }

    #[test]
    fn rule_rows_display_like_the_wpf_list() {
        let rule = BandwidthRule {
            process_name: Some("steam".into()),
            action: RuleAction::Limit,
            download_bytes_per_second: 1024,
            traffic_priority: TrafficPriority::High,
            ..BandwidthRule::default()
        };
        assert_eq!(target_of(Lang::En, &rule), "steam");
        assert_eq!(limit_of(Lang::En, &rule), "↓ 1.0 KB/s");
        assert_eq!(limit_and_priority_of(Lang::En, &rule), "↓ 1.0 KB/s · Priority: High");
        let block = BandwidthRule { action: RuleAction::Block, traffic_priority: TrafficPriority::High, ..BandwidthRule::default() };
        assert_eq!(limit_and_priority_of(Lang::En, &block), "");
        let allow = BandwidthRule { action: RuleAction::Allow, traffic_priority: TrafficPriority::Low, ..BandwidthRule::default() };
        assert_eq!(limit_and_priority_of(Lang::En, &allow), "Priority: Low");
        let service = BandwidthRule { service_name: Some("BITS".into()), ..BandwidthRule::default() };
        assert_eq!(target_of(Lang::En, &service), "BITS (service)");
    }

    #[test]
    fn schedules_shorten_runs_of_days() {
        let schedule = RuleSchedule {
            start_time: TimeOfDay::from_hms(9, 0, 0),
            end_time: TimeOfDay::from_hms(17, 0, 0),
            more_hours: None,
            active_days: Some(vec![
                DayOfWeek::Monday,
                DayOfWeek::Tuesday,
                DayOfWeek::Wednesday,
                DayOfWeek::Thursday,
                DayOfWeek::Friday,
                DayOfWeek::Sunday,
            ]),
        };
        // The week runs Sunday-first (as in en-US), so Sunday through Friday is one run.
        assert_eq!(schedule_of(Lang::En, Some(&schedule)), "09:00 to 17:00, Sun to Fri");
        // With a gap (no Thursday) the run breaks into range + single days, like the WPF test.
        let gapped = RuleSchedule {
            start_time: None,
            end_time: None,
            more_hours: None,
            active_days: Some(vec![
                DayOfWeek::Sunday,
                DayOfWeek::Monday,
                DayOfWeek::Tuesday,
                DayOfWeek::Wednesday,
                DayOfWeek::Friday,
                DayOfWeek::Saturday,
            ]),
        };
        assert_eq!(schedule_of(Lang::En, Some(&gapped)), "Sun to Wed, Fri, Sat");
        assert_eq!(schedule_of(Lang::En, None), "Always");
        assert_eq!(schedule_of(Lang::En, Some(&RuleSchedule::default())), "Always");
        assert_eq!(schedule_of(Lang::En, Some(&RuleSchedule { start_time: TimeOfDay::from_hms(1, 0, 0), ..RuleSchedule::default() })), "Always");
    }

    #[test]
    fn network_and_quota_columns() {
        let mut rule = BandwidthRule::default();
        assert_eq!(network_of(Lang::En, &rule), "");
        rule.metered_only = true;
        assert_eq!(network_of(Lang::En, &rule), "Metered only");
        rule.network_names = Some(vec!["Home".into(), "Cafe".into()]);
        assert_eq!(network_of(Lang::En, &rule), "Metered, on Home, Cafe");
        rule.metered_only = false;
        assert_eq!(network_of(Lang::En, &rule), "On Home, Cafe");

        let quota = QuotaConfig { limit_bytes: 2 * 1024 * 1024, period: QuotaPeriod::Daily, ..QuotaConfig::default() };
        assert_eq!(quota_of(Lang::En, Some(&quota), None), "0 B of 2.0 MB today");
        let usage = QuotaState { used_bytes: 1024 * 1024, is_exceeded: true, ..QuotaState::default() };
        assert_eq!(quota_of(Lang::En, Some(&quota), Some(&usage)), "1.0 MB of 2.0 MB today (used up)");
        assert_eq!(quota_of(Lang::En, None, Some(&usage)), "");
    }

    #[test]
    fn sorting_puts_targets_and_names_in_order() {
        let mut rules = vec![
            BandwidthRule { process_name: Some("zoom".into()), ..BandwidthRule::default() },
            BandwidthRule { process_name: Some("chrome".into()), name: "b".into(), ..BandwidthRule::default() },
            BandwidthRule { process_name: Some("Chrome".into()), name: "a".into(), ..BandwidthRule::default() },
        ];
        sort_rules_for_display(Lang::En, &mut rules);
        let names: Vec<String> = rules.iter().map(|r| format!("{}:{}", r.process_name.clone().unwrap(), r.name)).collect();
        assert_eq!(names, vec!["Chrome:a", "chrome:b", "zoom:"]);
    }

    #[test]
    fn rule_filter_matches_app_name_group_profile_state_and_note() {
        let rule = BandwidthRule {
            process_name: Some("steam".into()),
            name: "Work hours".into(),
            group_name: Some("Games".into()),
            profile_name: Some("Gaming".into()),
            note: Some("keep downloads after five".into()),
            enabled: true,
            ..BandwidthRule::default()
        };
        assert!(matches_rule_filter(Lang::En, &rule, ""));
        assert!(matches_rule_filter(Lang::En, &rule, "steam"));
        assert!(matches_rule_filter(Lang::En, &rule, "work"));
        assert!(matches_rule_filter(Lang::En, &rule, "games"));
        assert!(matches_rule_filter(Lang::En, &rule, "gaming"));
        assert!(matches_rule_filter(Lang::En, &rule, "after five"));
        assert!(matches_rule_filter(Lang::En, &rule, "on"));
        assert!(matches_rule_filter(Lang::En, &rule, "limit"));
        assert!(!matches_rule_filter(Lang::En, &rule, "off"));
        assert!(!matches_rule_filter(Lang::En, &rule, "chrome"));

        let disabled = BandwidthRule { enabled: false, ..rule.clone() };
        assert!(matches_rule_filter(Lang::En, &disabled, "off"));
        assert!(!matches_rule_filter(Lang::En, &disabled, "on"));
        // The state matches in the UI language too ("Activada" / "Desactivada" in Spanish).
        assert!(matches_rule_filter(Lang::Es, &disabled, "desactivada"));
        assert!(matches_rule_filter(Lang::Es, &rule, "activada"));
    }

    #[test]
    fn draft_round_trips_new_rule_fields() {
        let mut rule = base_rule();
        rule.note = Some("Keep downloads after five".into());
        rule.traffic_scope = TrafficScope::Internet;
        rule.skip_pc_limit = true;
        rule.limit_each_process = true;
        rule.limit_each_connection = true;
        rule.include_children = true;
        rule.remote_port_filter = Some(PortFilter::parse("80, 443, 8000-8100"));
        rule.schedule = Some(RuleSchedule {
            start_time: TimeOfDay::from_hms(8, 0, 0),
            end_time: TimeOfDay::from_hms(12, 0, 0),
            more_hours: Some(vec![ScheduleHours {
                start_time: TimeOfDay::from_hms(13, 0, 0),
                end_time: TimeOfDay::from_hms(17, 0, 0),
            }]),
            active_days: None,
        });
        rule.quota = Some(QuotaConfig { limit_bytes: 2_000_000_000, period: QuotaPeriod::Monthly, on_exceeded: QuotaAction::Throttle, throttle_bytes_per_second: 10 * 1024, warning_percent: 80, reset_day: 1 });
        let draft = RuleDraft::from_rule(&rule);
        assert_eq!(draft.note, "Keep downloads after five");
        assert_eq!(draft.traffic_scope, TrafficScope::Internet);
        assert!(draft.skip_pc_limit && draft.limit_each_process && draft.limit_each_connection && draft.include_children);
        assert_eq!(draft.port_filter, "80, 443, 8000-8100");
        assert_eq!(draft.more_hours, vec![("13:00".to_string(), "17:00".to_string())]);
        assert_eq!(draft.quota_megabytes, "2 GB");
        let built = draft.build(Some(&rule)).unwrap();
        assert_eq!(built.note.as_deref(), Some("Keep downloads after five"));
        assert_eq!(built.traffic_scope, TrafficScope::Internet);
        assert!(built.skip_pc_limit && built.limit_each_process && built.limit_each_connection && built.include_children);
        assert_eq!(built.remote_port_filter.as_ref().unwrap().text(), "80, 443, 8000-8100");
        let sched = built.schedule.clone().unwrap();
        assert_eq!(sched.more_hours.as_ref().unwrap().len(), 1);
        assert_eq!(sched.more_hours.unwrap()[0].end_time, TimeOfDay::from_hms(17, 0, 0));
        assert_eq!(built.quota.unwrap().limit_bytes, 2_000_000_000);
        assert_eq!(schedule_of(Lang::En, built.schedule.as_ref()), "08:00 to 12:00, 13:00 to 17:00");
    }

    #[test]
    fn draft_validates_note_ports_and_more_hours() {
        let mut draft = RuleDraft { process_name: "steam".into(), download_kbps: "100".into(), ..RuleDraft::default() };
        draft.note = "x".repeat(501);
        assert_eq!(draft.build(None).unwrap_err(), ("RuleEditor_NoteTooLong", DraftField::Note));
        draft.note = "x".repeat(500);
        assert!(draft.build(None).is_ok());

        draft.port_filter = "80, 443".into();
        assert_eq!(draft.build(None).unwrap().remote_port_filter.unwrap().text(), "80, 443");
        draft.port_filter = "70000".into();
        assert_eq!(draft.build(None).unwrap_err(), ("RuleEditor_PortOutOfRange", DraftField::Port));
        draft.port_filter = "100-50".into();
        assert_eq!(draft.build(None).unwrap_err(), ("RuleEditor_PortBackwards", DraftField::Port));
        draft.port_filter = "80,".into();
        assert_eq!(draft.build(None).unwrap_err(), ("RuleEditor_PortMissing", DraftField::Port));
        draft.port_filter = "http".into();
        assert_eq!(draft.build(None).unwrap_err(), ("RuleEditor_BadPort", DraftField::Port));
        draft.port_filter.clear();

        draft.schedule_start = "09:00".into();
        draft.schedule_end = "11:00".into();
        draft.more_hours = vec![("13:00".into(), "".into())];
        assert_eq!(draft.build(None).unwrap_err(), ("RuleEditor_BadTime", DraftField::MoreHours));
        draft.more_hours = vec![("13:00".into(), "15:00".into()), ("  ".into(), "".into())];
        let built = draft.build(None).unwrap();
        assert_eq!(built.schedule.as_ref().unwrap().more_hours.as_ref().unwrap().len(), 1);

        // Only more hours with the main hours empty promotes the first stretch.
        draft.schedule_start.clear();
        draft.schedule_end.clear();
        let built = draft.build(None).unwrap();
        let sched = built.schedule.unwrap();
        assert_eq!(sched.start_time, TimeOfDay::from_hms(13, 0, 0));
        assert!(sched.more_hours.is_none());

        // Section mapping opens the right section on save.
        assert_eq!(section_of_field(DraftField::End), Some(RuleSection::Schedule));
        assert_eq!(section_of_field(DraftField::Port), Some(RuleSection::Connections));
        assert_eq!(section_of_field(DraftField::Quota), Some(RuleSection::DataCap));
        assert_eq!(section_of_field(DraftField::Note), Some(RuleSection::Grouping));
        assert_eq!(section_of_field(DraftField::Target), None);
    }

    #[test]
    fn host_programs_force_each_process_and_block_rules_drop_skip_pc() {
        let mut draft = RuleDraft { process_name: "python".into(), download_kbps: "1 MB/s".into(), ..RuleDraft::default() };
        assert!(draft.forces_each_process());
        let rule = draft.build(None).unwrap();
        assert!(rule.limit_each_process);
        assert_eq!(rule.download_bytes_per_second, 1024 * 1024);
        assert_eq!(draft.build(None).unwrap().include_children, false);

        let mut child = RuleDraft { process_name: "steam".into(), download_kbps: "64".into(), include_children: true, skip_pc_limit: true, ..RuleDraft::default() };
        assert!(child.can_include_children());
        assert!(child.build(None).unwrap().include_children);
        let blocked = RuleDraft { action: RuleAction::Block, ..child.clone() };
        assert!(!blocked.build(None).unwrap().skip_pc_limit);
        // A service or shell program never includes the programs it starts.
        child.service_name = "BITS".into();
        child.process_name.clear();
        child.download_kbps = "64".into();
        assert!(!child.can_include_children());
    }

    #[test]
    fn bits_unit_drafts_use_kbps_and_show_in_bits() {
        let rule = BandwidthRule { process_name: Some("steam".into()), download_bytes_per_second: 2_500_000, ..BandwidthRule::default() };
        let draft = RuleDraft::from_rule_unit(&rule, RateDisplayUnit::BitsPerSecond);
        assert_eq!(draft.download_kbps, "20000");
        assert_eq!(draft.throttle_kbps, "80", "a draft in bits defaults the throttle to 80 Kbps");
        let fresh = RuleDraft::new_for_unit(RateDisplayUnit::BitsPerSecond);
        assert_eq!(fresh.throttle_kbps, "80");
        let mut typed = RuleDraft::new_for_unit(RateDisplayUnit::BitsPerSecond);
        typed.process_name = "steam".into();
        typed.download_kbps = "20 Mbps".into();
        typed.has_quota = true;
        typed.quota_megabytes = "2 GiB".into();
        typed.throttle_kbps = "1 Mbps".into();
        let built = typed.build(None).unwrap();
        assert_eq!(built.download_bytes_per_second, 2_500_000);
        assert_eq!(built.quota.as_ref().unwrap().limit_bytes, 2 * 1024 * 1024 * 1024);
        assert_eq!(built.quota.as_ref().unwrap().throttle_bytes_per_second, 125_000);
        assert_eq!(limit_of_unit(Lang::En, &rule, RateDisplayUnit::BitsPerSecond), "↓ 20.0 Mbps");
        let alert = AlertDraft::new_for_unit(RateDisplayUnit::BitsPerSecond);
        assert_eq!(alert.threshold_kbps, "8000");
        let mut draft = AlertDraft::new_for_unit(RateDisplayUnit::BitsPerSecond);
        draft.threshold_kbps = "10 Mbps".into();
        assert_eq!(draft.build(None).unwrap().threshold_bytes_per_second, 1_250_000);
    }

    #[test]
    fn closed_sections_summarize_what_is_set() {
        let mut draft = RuleDraft::default();
        assert_eq!(schedule_summary(Lang::En, &draft), "Always");
        assert_eq!(connections_summary(Lang::En, &draft), "All connections");
        assert_eq!(networks_summary(Lang::En, &draft), "Any network");
        assert_eq!(data_cap_summary(Lang::En, &draft), "No data cap");
        assert_eq!(grouping_summary(Lang::En, &draft), "Not set");

        draft.schedule_start = "09:00".into();
        draft.schedule_end = "17:00".into();
        draft.days[1] = true;
        draft.days[2] = true;
        draft.days[3] = true;
        assert_eq!(schedule_summary(Lang::En, &draft), "09:00 to 17:00 · Mon to Wed");
        draft.more_hours = vec![("20:00".into(), "22:00".into())];
        assert_eq!(schedule_summary(Lang::En, &draft), "09:00 to 17:00 · 20:00 to 22:00 · Mon to Wed");

        draft.traffic_scope = TrafficScope::Internet;
        draft.port_filter = "443".into();
        assert_eq!(connections_summary(Lang::En, &draft), "Internet only · Ports 443");

        draft.metered_only = true;
        draft.network_names = "Home WiFi\nCafe".into();
        assert_eq!(networks_summary(Lang::En, &draft), "Metered only · Home WiFi · Cafe");

        draft.has_quota = true;
        draft.quota_megabytes = "2 GiB".into();
        draft.quota_period = QuotaPeriod::Monthly;
        assert_eq!(data_cap_summary(Lang::En, &draft), "2 GiB per month");

        draft.name = "Work".into();
        draft.group_name = "Games".into();
        draft.note = "Keep downloads after five\nsecond line".into();
        assert_eq!(grouping_summary(Lang::En, &draft), "Work · Games · Keep downloads after five");
        draft.note = "x".repeat(50);
        assert!(grouping_summary(Lang::En, &draft).contains('…'));
    }

    #[test]
    fn missing_programs_are_detected_only_for_exact_paths() {
        let missing = BandwidthRule { process_path: Some(r"C:\definitely\not\here\moved.exe".into()), ..BandwidthRule::default() };
        assert!(program_not_found(&missing));
        // A name-only rule or a wildcard can't say the program is gone.
        assert!(!program_not_found(&BandwidthRule { process_name: Some("steam".into()), ..BandwidthRule::default() }));
        assert!(!program_not_found(&BandwidthRule { process_path: Some(r"C:\Games\*\game.exe".into()), ..BandwidthRule::default() }));
        // A service rule is never a missing program.
        assert!(!program_not_found(&BandwidthRule { service_name: Some("BITS".into()), process_path: Some(r"C:\nope.exe".into()), ..BandwidthRule::default() }));
        // A file that is really there is found.
        let existing = std::env::current_exe().unwrap().to_string_lossy().to_string();
        assert!(!program_not_found(&BandwidthRule { process_path: Some(existing), ..BandwidthRule::default() }));
    }

    #[test]
    fn expired_scope_port_and_hint_texts() {
        let now = chrono::Utc::now();
        let mut rule = BandwidthRule {
            process_name: Some("steam".into()),
            action: RuleAction::Limit,
            enabled: true,
            traffic_scope: TrafficScope::Local,
            skip_pc_limit: true,
            remote_port_filter: Some(PortFilter::from(443)),
            ..BandwidthRule::default()
        };
        assert_eq!(state_of_rule(Lang::En, &rule, now), "On");
        rule.active_until = Some(now - chrono::Duration::hours(1));
        assert!(is_expired(&rule, now));
        assert_eq!(state_of_rule(Lang::En, &rule, now), "Expired");
        assert!(matches_rule_filter(Lang::En, &rule, "expired"));
        assert_eq!(scope_of(Lang::En, &rule), "Local network only");
        assert_eq!(port_of(&rule), "443");
        let hints = rule_hints(Lang::En, &rule);
        assert!(hints.iter().any(|h| h.contains("443")));
        assert!(hints.iter().any(|h| h.contains("whole-PC")));
        let internet = BandwidthRule { traffic_scope: TrafficScope::Internet, ..BandwidthRule::default() };
        assert_eq!(scope_of(Lang::En, &internet), "Internet only");
        let plain = BandwidthRule::default();
        assert_eq!(scope_of(Lang::En, &plain), "");
        assert!(rule_hints(Lang::En, &plain).is_empty());
    }
}
