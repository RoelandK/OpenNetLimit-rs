//! Pure rule/alert editor drafts and display helpers, ported from `RuleDraft.cs` and
//! `RulesViewModel.cs` (`RuleRow`, `AlertRow`).

use crate::format::{self, BYTES_PER_KB, BYTES_PER_MB};
use crate::localization::{format as tr, format_owned, text, Lang};
use chrono::Timelike;
use onl_core::models::{
    BandwidthAlertRule, BandwidthRule, DayOfWeek, PortFilter, QuotaAction, QuotaConfig, QuotaPeriod,
    RuleAction, RuleDirection, RuleSchedule, TimeOfDay, TrafficPriority,
};
use serde::Deserialize;

pub const DEFAULT_THROTTLE_BYTES_PER_SECOND: i64 = 10 * BYTES_PER_KB;
pub const DEFAULT_WARNING_PERCENT: i32 = 80;

/// The editor field an error is about, so the dialog can mark it.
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
    pub schedule_start: String,
    pub schedule_end: String,
    /// Checked days, indexed Sunday = 0. None checked means every day.
    pub days: [bool; 7],
    pub metered_only: bool,
    pub network_names: String,
    pub group_name: String,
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
            schedule_start: String::new(),
            schedule_end: String::new(),
            days: [false; 7],
            metered_only: false,
            network_names: String::new(),
            group_name: String::new(),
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
    pub fn from_rule(rule: &BandwidthRule) -> Self {
        let mut draft = RuleDraft {
            name: rule.name.clone(),
            process_name: rule.process_name.clone().unwrap_or_default(),
            process_path: rule.process_path.clone().unwrap_or_default(),
            service_name: rule.service_name.clone().unwrap_or_default(),
            action: rule.action,
            traffic_priority: rule.traffic_priority,
            // Show what the engine applies: a direction the rule leaves out isn't limited.
            download_kbps: format::units(
                if rule.direction == RuleDirection::Upload { 0 } else { rule.download_bytes_per_second },
                BYTES_PER_KB,
            )
            .to_string(),
            upload_kbps: format::units(
                if rule.direction == RuleDirection::Download { 0 } else { rule.upload_bytes_per_second },
                BYTES_PER_KB,
            )
            .to_string(),
            schedule_start: rule.schedule.as_ref().and_then(|s| s.start_time).map(format_time).unwrap_or_default(),
            schedule_end: rule.schedule.as_ref().and_then(|s| s.end_time).map(format_time).unwrap_or_default(),
            metered_only: rule.metered_only,
            network_names: rule.network_names.clone().unwrap_or_default().join("\n"),
            group_name: rule.group_name.clone().unwrap_or_default(),
            enabled: rule.enabled,
            has_quota: rule.quota.is_some(),
            ..RuleDraft::default()
        };
        if let Some(schedule) = &rule.schedule {
            for day in schedule.active_days.clone().unwrap_or_default() {
                draft.days[day_index(day)] = true;
            }
        }
        if let Some(quota) = &rule.quota {
            draft.quota_megabytes = format::units(quota.limit_bytes, BYTES_PER_MB).to_string();
            draft.quota_period = quota.period;
            draft.quota_action = quota.on_exceeded;
            draft.throttle_kbps = format::units(quota.throttle_bytes_per_second, BYTES_PER_KB).to_string();
        }
        draft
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
        rule.metered_only = self.metered_only;
        let networks = network_lines(&self.network_names);
        rule.network_names = if networks.is_empty() { None } else { Some(networks) };

        if self.action == RuleAction::Limit {
            let original_down = match original {
                Some(o) if o.direction != RuleDirection::Upload => o.download_bytes_per_second,
                _ => 0,
            };
            let original_up = match original {
                Some(o) if o.direction != RuleDirection::Download => o.upload_bytes_per_second,
                _ => 0,
            };
            let down = format::try_bytes(&self.download_kbps, BYTES_PER_KB, original_down)
                .ok_or(("RuleEditor_BadNumber", DraftField::Download))?;
            let up = format::try_bytes(&self.upload_kbps, BYTES_PER_KB, original_up)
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
        // A time window needs both ends. A lone time the rule already had is left as it was.
        if start_time.is_some() != end_time.is_some() && (start_time != old_start || end_time != old_end) {
            return Err((
                "RuleEditor_BadTime",
                if start_time.is_none() { DraftField::Start } else { DraftField::End },
            ));
        }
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
                more_hours: None,
                active_days: if days.is_empty() { None } else { Some(days) },
            })
        };

        if !self.has_quota {
            rule.quota = None;
            return Ok(rule);
        }

        let old_quota = original.and_then(|o| o.quota.as_ref());
        let quota_bytes = format::try_bytes(&self.quota_megabytes, BYTES_PER_MB, old_quota.map(|q| q.limit_bytes).unwrap_or(0))
            .filter(|v| *v != 0)
            .ok_or(("RuleEditor_NeedQuota", DraftField::Quota))?;
        let mut throttle = old_quota.map(|q| q.throttle_bytes_per_second).unwrap_or(DEFAULT_THROTTLE_BYTES_PER_SECOND);
        if self.quota_action == QuotaAction::Throttle {
            throttle = format::try_bytes(&self.throttle_kbps, BYTES_PER_KB, throttle)
                .filter(|v| *v != 0)
                .ok_or(("RuleEditor_NeedThrottle", DraftField::Throttle))?;
        }
        rule.quota = Some(QuotaConfig {
            limit_bytes: quota_bytes,
            period: self.quota_period,
            on_exceeded: self.quota_action,
            throttle_bytes_per_second: throttle,
            warning_percent: old_quota.map(|q| q.warning_percent).unwrap_or(DEFAULT_WARNING_PERCENT),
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
            cooldown_minutes: "5".into(),
            enabled: true,
        }
    }
}

impl AlertDraft {
    pub fn from_alert(alert: &BandwidthAlertRule) -> Self {
        Self {
            name: alert.name.clone(),
            process_name: alert.process_name.clone().unwrap_or_default(),
            process_path: alert.process_path.clone().unwrap_or_default(),
            direction: alert.direction,
            threshold_kbps: format::units(alert.threshold_bytes_per_second, BYTES_PER_KB).to_string(),
            cooldown_minutes: format::units(alert.cooldown_seconds as i64, 60).to_string(),
            enabled: alert.enabled,
        }
    }

    /// Builds the alert, or returns the resource key saying what's wrong.
    pub fn build(&self, original: Option<&BandwidthAlertRule>) -> Result<BandwidthAlertRule, &'static str> {
        let threshold = format::try_bytes(
            &self.threshold_kbps,
            BYTES_PER_KB,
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
    let down = if rule.direction == RuleDirection::Upload { 0 } else { rule.download_bytes_per_second };
    let up = if rule.direction == RuleDirection::Download { 0 } else { rule.upload_bytes_per_second };
    let mut parts: Vec<String> = Vec::new();
    if down > 0 {
        parts.push(format!("↓ {}", onl_core::format_rate(down)));
    }
    if up > 0 {
        parts.push(format!("↑ {}", onl_core::format_rate(up)));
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
    let mut parts: Vec<String> = Vec::new();
    if rule.action == RuleAction::Limit {
        parts.push(limit_of(lang, rule));
    }
    if rule.action != RuleAction::Block && rule.traffic_priority != TrafficPriority::Normal {
        parts.push(tr(lang, "Rules_PriorityNote", &[&priority_name(lang, rule.traffic_priority)]));
    }
    parts.join(" · ")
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
        });
        rule.metered_only = true;
        rule.network_names = Some(vec!["Home WiFi".into(), "Cafe".into()]);

        let draft = RuleDraft::from_rule(&rule);
        assert_eq!(draft.download_kbps, "1024");
        assert_eq!(draft.schedule_start, "22:00");
        assert_eq!(draft.schedule_end, "06:30");
        assert!(draft.days[1] && draft.days[5] && !draft.days[0]);
        assert!(draft.has_quota);
        assert_eq!(draft.quota_megabytes, "2048");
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
}
