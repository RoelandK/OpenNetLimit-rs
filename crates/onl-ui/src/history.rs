//! History tab helpers: stats entry shapes, time-range spans, UTC-period to local-time conversion,
//! chart labels and axis steps, top-app rows and CSV export, ported from the OpenNetLimit 1.3.1
//! `HistoryViewModel.cs`.

use crate::localization::Lang;
use chrono::{DateTime, Datelike, Duration, Local, Months, NaiveDate, NaiveDateTime, Timelike, Utc};
use serde::{Deserialize, Serialize};

pub const ALL_PROCESSES: &str = "ALL";
pub const CSV_HEADER: &str = "process_name,period_utc,start_local,end_local,bytes_received,bytes_sent";

/// The time ranges the History tab offers (the numbers are the days each one covers, as in the
/// original's `HistorySpan`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HistorySpan {
    #[default]
    Last24Hours,
    Last7Days,
    Last30Days,
    Last90Days,
    Last12Months,
}

impl HistorySpan {
    pub const ALL: [HistorySpan; 5] = [
        HistorySpan::Last24Hours,
        HistorySpan::Last7Days,
        HistorySpan::Last30Days,
        HistorySpan::Last90Days,
        HistorySpan::Last12Months,
    ];

    pub fn days(self) -> i32 {
        match self {
            HistorySpan::Last24Hours => 1,
            HistorySpan::Last7Days => 7,
            HistorySpan::Last30Days => 30,
            HistorySpan::Last90Days => 90,
            HistorySpan::Last12Months => 365,
        }
    }

    /// Only the 24-hour range shows hours; the longer ranges show days (or months for a year).
    pub fn is_hourly(self) -> bool {
        self == HistorySpan::Last24Hours
    }

    pub fn label_key(self) -> &'static str {
        match self {
            HistorySpan::Last24Hours => "History_Last24Hours",
            HistorySpan::Last7Days => "History_Last7Days",
            HistorySpan::Last30Days => "History_Last30Days",
            HistorySpan::Last90Days => "History_Last90Days",
            HistorySpan::Last12Months => "History_Last12Months",
        }
    }
}

/// One row of `STATS_HOURLY` / `STATS_DAILY`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct HistoryEntry {
    pub process_name: String,
    /// "2026-12-18T14" for an hour, "2026-12-18" for a day, both UTC, or "2026-12" for a month
    /// added up on this side.
    pub period: String,
    pub bytes_received: i64,
    pub bytes_sent: i64,
    /// How much of the two above went over the internet and how much stayed on the local network;
    /// all four are absent for history recorded by versions before the split.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub internet_bytes_received: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub internet_bytes_sent: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_bytes_received: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_bytes_sent: Option<i64>,
}

impl HistoryEntry {
    pub fn total(&self) -> i64 {
        self.bytes_received.saturating_add(self.bytes_sent)
    }
}

/// One row of `STATS_TOP`: an app's traffic over the requested number of days.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct TopEntry {
    pub process_name: String,
    pub total_bytes_received: i64,
    pub total_bytes_sent: i64,
}

impl TopEntry {
    pub fn total(&self) -> i64 {
        self.total_bytes_received.max(0).saturating_add(self.total_bytes_sent.max(0))
    }
}

/// A row of the Top apps table, with its share of all listed apps' traffic.
#[derive(Debug, Clone, PartialEq)]
pub struct TopAppRow {
    pub process_name: String,
    pub bytes_received: i64,
    pub bytes_sent: i64,
    pub total: i64,
    pub share_percent: f64,
}

/// Turns a `STATS_TOP` reply into rows sorted by total traffic, then name. Negative counts are
/// treated as zero; shares are clamped to 0..100 and are 0 when nothing was used.
pub fn build_top_apps(entries: &[TopEntry]) -> Vec<TopAppRow> {
    let grand_total: f64 = entries
        .iter()
        .map(|entry| {
            entry.total_bytes_received.max(0) as f64 + entry.total_bytes_sent.max(0) as f64
        })
        .sum();
    let mut rows: Vec<TopAppRow> = entries
        .iter()
        .map(|entry| {
            let received = entry.total_bytes_received.max(0);
            let sent = entry.total_bytes_sent.max(0);
            let total = received.saturating_add(sent);
            let share = if grand_total > 0.0 {
                (total as f64 * 100.0 / grand_total).clamp(0.0, 100.0)
            } else {
                0.0
            };
            TopAppRow {
                process_name: entry.process_name.clone(),
                bytes_received: received,
                bytes_sent: sent,
                total,
                share_percent: share,
            }
        })
        .collect();
    rows.sort_by(|a, b| {
        b.total
            .cmp(&a.total)
            .then_with(|| a.process_name.to_lowercase().cmp(&b.process_name.to_lowercase()))
    });
    rows
}

/// The days to ask the service for. 12 months starts on the first of a month, 11 months before
/// this one, so every bar is a whole month up to today.
pub fn days_back(span: HistorySpan, utc_now: DateTime<Utc>) -> i32 {
    if span != HistorySpan::Last12Months {
        return span.days();
    }
    let today = utc_now.date_naive();
    let months_back = today.year() * 12 + today.month0() as i32 - 11;
    let start = NaiveDate::from_ymd_opt(
        months_back.div_euclid(12),
        (months_back.rem_euclid(12) + 1) as u32,
        1,
    )
    .unwrap_or(today);
    (today - start).num_days().max(1) as i32
}

fn named_process(process: Option<&str>) -> Option<&str> {
    process
        .map(str::trim)
        .filter(|p| !p.is_empty() && !p.eq_ignore_ascii_case(ALL_PROCESSES))
}

/// The pipe command that asks for the chart's entries. 90 days and 12 months tell the service
/// how far back to go with a JSON payload; the shorter ranges use the plain commands.
pub fn chart_command(span: HistorySpan, days: i32, process: Option<&str>) -> String {
    let process = named_process(process);
    match span {
        HistorySpan::Last90Days | HistorySpan::Last12Months => {
            let payload = serde_json::json!({ "process": process, "days": days });
            format!("STATS_DAILY {payload}")
        }
        HistorySpan::Last24Hours => match process {
            Some(name) => format!("STATS_HOURLY {name}"),
            None => "STATS_HOURLY".to_string(),
        },
        HistorySpan::Last7Days | HistorySpan::Last30Days => match process {
            Some(name) => format!("STATS_DAILY {name}"),
            None => "STATS_DAILY".to_string(),
        },
    }
}

/// The pipe command for the Top apps table: `STATS_TOP <days>`.
pub fn top_command(days: i32) -> String {
    format!("STATS_TOP {days}")
}

fn sum_of_split(days: &[HistoryEntry], pick: impl Fn(&HistoryEntry) -> Option<i64>) -> Option<i64> {
    let mut any = false;
    let mut sum: i64 = 0;
    for day in days {
        if let Some(value) = pick(day) {
            any = true;
            sum = sum.saturating_add(value);
        }
    }
    any.then_some(sum)
}

/// Daily totals added up per month, as "2026-12": a year of days is too many bars to read.
fn by_month(days: Vec<HistoryEntry>) -> Vec<HistoryEntry> {
    let mut months: Vec<(String, Vec<HistoryEntry>)> = Vec::new();
    for day in days {
        let key: String = day.period.chars().take(7).collect();
        match months.iter_mut().find(|(existing, _)| *existing == key) {
            Some((_, group)) => group.push(day),
            None => months.push((key, vec![day])),
        }
    }
    months.sort_by(|a, b| a.0.cmp(&b.0));
    months
        .into_iter()
        .map(|(month, group)| HistoryEntry {
            process_name: group.first().map(|d| d.process_name.clone()).unwrap_or_default(),
            period: month,
            bytes_received: group.iter().map(|d| d.bytes_received).sum(),
            bytes_sent: group.iter().map(|d| d.bytes_sent).sum(),
            internet_bytes_received: sum_of_split(&group, |d| d.internet_bytes_received),
            internet_bytes_sent: sum_of_split(&group, |d| d.internet_bytes_sent),
            local_bytes_received: sum_of_split(&group, |d| d.local_bytes_received),
            local_bytes_sent: sum_of_split(&group, |d| d.local_bytes_sent),
        })
        .collect()
}

/// Narrows what the service sent to the range the chart shows: 7 days drops older daily rows,
/// 12 months adds the days up per month, and the other ranges show the reply as it came.
pub fn filter_entries_for_span(
    entries: Vec<HistoryEntry>,
    span: HistorySpan,
    utc_now: DateTime<Utc>,
) -> Vec<HistoryEntry> {
    match span {
        HistorySpan::Last12Months => by_month(entries),
        HistorySpan::Last7Days => {
            let cutoff = (utc_now - Duration::days(7)).format("%Y-%m-%d").to_string();
            entries
                .into_iter()
                .filter(|entry| {
                    NaiveDate::parse_from_str(entry.period.trim(), "%Y-%m-%d").is_err()
                        || entry.period.trim() >= cutoff.as_str()
                })
                .collect()
        }
        _ => entries,
    }
}

/// When a period the service names starts and ends in the PC's time zone, as local naive times.
/// `offset_seconds` is the local offset from UTC (east positive). Accepts hours ("2026-12-18T14"),
/// days ("2026-12-18") and months ("2026-12", added up on this side). `None` when the period isn't
/// one of those formats.
pub fn local_span(period: &str, hourly: bool, offset_seconds: i32) -> Option<(NaiveDateTime, NaiveDateTime)> {
    let text = period.trim();
    let (start_utc, end_utc): (NaiveDateTime, NaiveDateTime) = if hourly {
        // "2026-12-18T14": chrono's NaiveDateTime parser wants minutes too, so split it by hand.
        let (date_part, hour_part) = text.split_once('T')?;
        let date = NaiveDate::parse_from_str(date_part, "%Y-%m-%d").ok()?;
        if hour_part.is_empty() || hour_part.len() > 2 || !hour_part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let hour: u32 = hour_part.parse().ok()?;
        if hour > 23 {
            return None;
        }
        let start = date.and_hms_opt(hour, 0, 0)?;
        (start, start + Duration::hours(1))
    } else if text.len() == 7 {
        let start = NaiveDate::parse_from_str(&format!("{text}-01"), "%Y-%m-%d")
            .ok()?
            .and_hms_opt(0, 0, 0)?;
        let end = start.checked_add_months(Months::new(1))?;
        (start, end)
    } else {
        let start = NaiveDate::parse_from_str(text, "%Y-%m-%d").ok()?.and_hms_opt(0, 0, 0)?;
        (start, start + Duration::days(1))
    };
    let offset = Duration::seconds(offset_seconds as i64);
    Some((start_utc + offset, end_utc + offset))
}

fn local_text(time: NaiveDateTime) -> String {
    time.format("%Y-%m-%d %H:%M").to_string()
}

/// A CSV cell. A process name starting with = + - @ (or tab/CR) would run as a formula in Excel
/// or Sheets, so a leading quote makes it text. Cells with separators are quoted.
pub fn csv_text(value: &str) -> String {
    let mut text = value;
    let mut prefixed = String::new();
    if let Some(first) = text.chars().next() {
        if matches!(first, '=' | '+' | '-' | '@' | '\t' | '\r') {
            prefixed.push('\'');
            prefixed.push_str(text);
            text = &prefixed;
        }
    }
    if text.contains([',', '"', '\r', '\n']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text.to_string()
    }
}

/// The entries as CSV: the service's own columns plus when each period starts and ends locally.
/// Rows are separated by CRLF, as the original export writes them.
pub fn format_history_csv(entries: &[HistoryEntry], hourly: bool, offset_seconds: i32) -> String {
    let mut csv = String::new();
    csv.push_str(CSV_HEADER);
    csv.push_str("\r\n");
    for entry in entries {
        let span = local_span(&entry.period, hourly, offset_seconds);
        csv.push_str(&csv_text(&entry.process_name));
        csv.push(',');
        csv.push_str(&csv_text(&entry.period));
        csv.push(',');
        if let Some((start, _)) = span {
            csv.push_str(&local_text(start));
        }
        csv.push(',');
        if let Some((_, end)) = span {
            csv.push_str(&local_text(end));
        }
        csv.push(',');
        csv.push_str(&entry.bytes_received.to_string());
        csv.push(',');
        csv.push_str(&entry.bytes_sent.to_string());
        csv.push_str("\r\n");
    }
    csv
}

/// Writes the CSV as UTF-8 with a byte order mark, so Excel reads names outside ASCII right.
pub fn write_history_csv(path: &std::path::Path, entries: &[HistoryEntry], hourly: bool, offset_seconds: i32) -> std::io::Result<()> {
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(format_history_csv(entries, hourly, offset_seconds).as_bytes());
    std::fs::write(path, bytes)
}

fn hour_label(local: NaiveDateTime, twelve_hour: bool) -> String {
    if twelve_hour {
        let hour = local.hour();
        let (h, suffix) = match hour {
            0 => (12, "AM"),
            1..=11 => (hour, "AM"),
            12 => (12, "PM"),
            _ => (hour - 12, "PM"),
        };
        format!("{h} {suffix}")
    } else {
        local.format("%H:%M").to_string()
    }
}

/// The chart's label for a period: the local hour ("09:00"), the day ("Dec 18") or the month
/// ("Dec 2026"), with the period kept as the service wrote it when it can't be read.
pub fn format_history_label(period: &str, hourly: bool, offset_seconds: i32) -> String {
    format_history_label_for(period, hourly, offset_seconds, Lang::Es)
}

/// Like [`format_history_label`], with English showing hours on a 12-hour clock ("9 AM"),
/// as the original does.
pub fn format_history_label_for(period: &str, hourly: bool, offset_seconds: i32, lang: Lang) -> String {
    let text = period.trim();
    if hourly {
        if let Some((start, _)) = local_span(text, true, offset_seconds) {
            return hour_label(start, lang == Lang::En);
        }
        return period.to_string();
    }
    if text.len() == 7 {
        if let Some((start, _)) = local_span(text, false, offset_seconds) {
            return start.format("%b %Y").to_string();
        }
        return period.to_string();
    }
    if let Ok(date) = NaiveDate::parse_from_str(text, "%Y-%m-%d") {
        return date.format("%b %d").to_string();
    }
    period.to_string()
}

/// The suggested export file name, saying whether the rows are hours, days or months.
pub fn export_file_name(span: HistorySpan) -> &'static str {
    match span {
        HistorySpan::Last24Hours => "opennetlimit-history-hourly.csv",
        HistorySpan::Last12Months => "opennetlimit-history-monthly.csv",
        _ => "opennetlimit-history-daily.csv",
    }
}

/// The chart's unit and its name for the tallest bar, so the axis never mixes MB and GB.
pub fn chart_unit(largest_bytes: i64) -> (f64, &'static str) {
    const GB: i64 = 1024 * 1024 * 1024;
    const MB: i64 = 1024 * 1024;
    if largest_bytes >= GB {
        (GB as f64, "GB")
    } else if largest_bytes >= MB {
        (MB as f64, "MB")
    } else {
        (1024.0, "KB")
    }
}

/// The gap between two grid lines in the chart's unit: 1, 2 or 5 times a power of ten, as small
/// as it can be with no more than four lines above zero.
pub fn axis_step(tallest: f64) -> f64 {
    let mut scale = 0.1_f64;
    loop {
        for digit in [1.0_f64, 2.0, 5.0] {
            if tallest <= 4.0 * digit * scale {
                return digit * scale;
            }
        }
        scale *= 10.0;
    }
}

/// A y-axis label in the chart's unit: whole numbers without decimals, others with up to two
/// ("2 GB", "1.5 GB", "0.5 GB").
pub fn format_chart_axis(value: f64, unit_name: &str) -> String {
    let v = value.max(0.0);
    let rounded = (v * 100.0).round() / 100.0;
    let text = if (rounded - rounded.round()).abs() < f64::EPSILON {
        format!("{rounded:.0}")
    } else {
        let trimmed = format!("{rounded:.2}");
        trimmed.trim_end_matches('0').trim_end_matches('.').to_string()
    };
    format!("{text} {unit_name}")
}

/// The top of the y axis: the tallest bar rounded up to the next grid line (at least one step).
pub fn chart_y_max(tallest: f64) -> f64 {
    let step = axis_step(tallest);
    (tallest / step).ceil().max(1.0) * step
}

/// The entries' total in the chosen range, and the split when the service reported one:
/// `(total, Some((internet, local)))`.
pub fn totals(entries: &[HistoryEntry]) -> (i64, Option<(i64, i64)>) {
    let total: i64 = entries.iter().map(|e| e.total()).sum();
    let split = if entries.iter().any(|e| e.internet_bytes_received.is_some()) {
        let mut internet = 0_i64;
        let mut local = 0_i64;
        for e in entries {
            internet = internet
                .saturating_add(e.internet_bytes_received.unwrap_or(0))
                .saturating_add(e.internet_bytes_sent.unwrap_or(0));
            local = local
                .saturating_add(e.local_bytes_received.unwrap_or(0))
                .saturating_add(e.local_bytes_sent.unwrap_or(0));
        }
        Some((internet, local))
    } else {
        None
    };
    (total, split)
}

/// Parses a stats reply into entries, or `None` when it isn't a list of entries.
pub fn parse_entries(reply: Option<&str>) -> Option<Vec<HistoryEntry>> {
    let text = reply?;
    serde_json::from_str::<Vec<HistoryEntry>>(text).ok()
}

/// Parses a `STATS_TOP` reply into entries, or `None` when it isn't a list.
pub fn parse_top_entries(reply: Option<&str>) -> Option<Vec<TopEntry>> {
    let text = reply?;
    serde_json::from_str::<Vec<TopEntry>>(text).ok()
}

/// Process names for the filter list ("ALL" first) from the top entries.
pub fn names_from_top(entries: &[TopEntry]) -> Vec<String> {
    let mut names = vec![ALL_PROCESSES.to_string()];
    for entry in entries {
        if !entry.process_name.is_empty()
            && !names.iter().any(|n| n.eq_ignore_ascii_case(&entry.process_name))
        {
            names.push(entry.process_name.clone());
        }
    }
    names
}

/// Parses a `STATS_TOP` reply into process names for the filter list ("ALL" first).
pub fn parse_top_names(reply: Option<&str>) -> Option<Vec<String>> {
    let entries = parse_top_entries(reply)?;
    Some(names_from_top(&entries))
}

/// The current local offset from UTC in seconds (east positive).
pub fn local_offset_seconds() -> i32 {
    use chrono::Offset;
    Local::now().offset().fix().local_minus_utc()
}

/// The command line for a history request (`STATS_HOURLY [process]`), kept for callers that only
/// need the plain forms.
pub fn stats_command(hourly: bool, process: &str) -> String {
    let verb = if hourly { "STATS_HOURLY" } else { "STATS_DAILY" };
    match named_process(Some(process)) {
        Some(name) => format!("{verb} {name}"),
        None => verb.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIVE_BEHIND: i32 = -5 * 3600;
    const HEADER: &str = "process_name,period_utc,start_local,end_local,bytes_received,bytes_sent\r\n";

    fn entry(name: &str, period: &str, received: i64, sent: i64) -> HistoryEntry {
        HistoryEntry {
            process_name: name.into(),
            period: period.into(),
            bytes_received: received,
            bytes_sent: sent,
            ..HistoryEntry::default()
        }
    }

    #[test]
    fn hourly_periods_export_in_local_time() {
        let csv = format_history_csv(&[entry("steam", "2026-12-18T14", 1000, 200)], true, FIVE_BEHIND);
        assert_eq!(csv, format!("{HEADER}steam,2026-12-18T14,2026-12-18 09:00,2026-12-18 10:00,1000,200\r\n"));
    }

    #[test]
    fn an_hour_just_after_utc_midnight_lands_on_the_local_day_before() {
        let csv = format_history_csv(&[entry("ALL", "2026-12-18T03", 5, 6)], true, FIVE_BEHIND);
        assert_eq!(csv, format!("{HEADER}ALL,2026-12-18T03,2026-12-17 22:00,2026-12-17 23:00,5,6\r\n"));
    }

    #[test]
    fn daily_periods_start_and_end_where_the_utc_day_does() {
        let csv = format_history_csv(&[entry("steam", "2026-12-18", 1000, 200)], false, FIVE_BEHIND);
        assert_eq!(csv, format!("{HEADER}steam,2026-12-18,2026-12-17 19:00,2026-12-18 19:00,1000,200\r\n"));
    }

    #[test]
    fn monthly_periods_export_with_their_month_span() {
        let csv = format_history_csv(&[entry("ALL", "2026-12", 1000, 200)], false, 0);
        assert_eq!(csv, format!("{HEADER}ALL,2026-12,2026-12-01 00:00,2027-01-01 00:00,1000,200\r\n"));
    }

    #[test]
    fn process_names_that_look_like_formulas_export_as_text() {
        let entries = vec![
            entry("=HYPERLINK(\"http://x\")", "2026-12-18T14", 1, 1),
            entry("-cmd", "2026-12-18T14", 1, 1),
            entry("a,b", "2026-12-18T14", 1, 1),
        ];
        let csv = format_history_csv(&entries, true, FIVE_BEHIND);
        let rows: Vec<&str> = csv.split("\r\n").collect();
        assert!(rows[1].starts_with("\"'=HYPERLINK(\"\"http://x\"\")\","));
        assert!(rows[2].starts_with("'-cmd,"));
        assert!(rows[3].starts_with("\"a,b\","));
    }

    #[test]
    fn a_period_it_cant_read_is_kept_as_the_service_wrote_it() {
        let csv = format_history_csv(&[entry("steam", "+later", 1000, 200)], true, FIVE_BEHIND);
        assert_eq!(csv, format!("{HEADER}steam,'+later,,,1000,200\r\n"));
    }

    #[test]
    fn hourly_chart_labels_show_local_hours() {
        assert_eq!(format_history_label("2026-12-18T14", true, FIVE_BEHIND), "09:00");
        assert_eq!(format_history_label("2026-12-18T03", true, FIVE_BEHIND), "22:00");
        assert_eq!(format_history_label_for("2026-12-18T14", true, FIVE_BEHIND, Lang::En), "9 AM");
        assert_eq!(format_history_label_for("2026-12-18T03", true, FIVE_BEHIND, Lang::En), "10 PM");
        assert_eq!(format_history_label_for("2026-12-18T00", true, 0, Lang::En), "12 AM");
        assert_eq!(format_history_label_for("2026-12-18T12", true, 0, Lang::En), "12 PM");
        assert_eq!(format_history_label("2026-12-18", false, FIVE_BEHIND), "Dec 18");
        assert_eq!(format_history_label("2026-12", false, 0), "Dec 2026");
        assert_eq!(format_history_label("weird", true, FIVE_BEHIND), "weird");
    }

    #[test]
    fn stats_commands_and_parsing() {
        assert_eq!(stats_command(true, "ALL"), "STATS_HOURLY");
        assert_eq!(stats_command(false, "steam"), "STATS_DAILY steam");
        assert_eq!(chart_command(HistorySpan::Last24Hours, 1, Some("ALL")), "STATS_HOURLY");
        assert_eq!(chart_command(HistorySpan::Last24Hours, 1, Some("steam")), "STATS_HOURLY steam");
        assert_eq!(chart_command(HistorySpan::Last7Days, 7, None), "STATS_DAILY");
        assert_eq!(chart_command(HistorySpan::Last30Days, 30, Some("zoom")), "STATS_DAILY zoom");
        let p90 = chart_command(HistorySpan::Last90Days, 90, Some("steam"));
        assert!(p90.starts_with("STATS_DAILY "));
        let payload: serde_json::Value = serde_json::from_str(p90.trim_start_matches("STATS_DAILY ")).unwrap();
        assert_eq!(payload["process"], "steam");
        assert_eq!(payload["days"], 90);
        let all90 = chart_command(HistorySpan::Last90Days, 90, None);
        let payload: serde_json::Value = serde_json::from_str(all90.trim_start_matches("STATS_DAILY ")).unwrap();
        assert!(payload["process"].is_null());
        assert_eq!(payload["days"], 90);
        assert_eq!(top_command(30), "STATS_TOP 30");

        let entries = parse_entries(Some(r#"[{"processName":"steam","period":"2026-12-18T14","bytesReceived":10,"bytesSent":2}]"#)).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].bytes_received, 10);
        assert!(parse_entries(Some(r#"{"error":"x"}"#)).is_none());
        assert!(parse_entries(None).is_none());
        let names = parse_top_names(Some(r#"[{"processName":"steam","totalBytesReceived":5,"totalBytesSent":1},{"processName":"msedge"}]"#)).unwrap();
        assert_eq!(names, vec!["ALL", "steam", "msedge"]);
        assert_eq!(export_file_name(HistorySpan::Last24Hours), "opennetlimit-history-hourly.csv");
        assert_eq!(export_file_name(HistorySpan::Last30Days), "opennetlimit-history-daily.csv");
        assert_eq!(export_file_name(HistorySpan::Last12Months), "opennetlimit-history-monthly.csv");
    }

    #[test]
    fn split_fields_are_read_when_present_and_ignored_when_absent() {
        let entries = parse_entries(Some(
            r#"[{"processName":"ALL","period":"2026-12-18T14","bytesReceived":100,"bytesSent":20,"internetBytesReceived":70,"internetBytesSent":10,"localBytesReceived":30,"localBytesSent":10}]"#,
        ))
        .unwrap();
        assert_eq!(entries[0].internet_bytes_received, Some(70));
        assert_eq!(entries[0].local_bytes_sent, Some(10));
        let plain = parse_entries(Some(r#"[{"processName":"ALL","period":"2026-12-18T15","bytesReceived":5,"bytesSent":1}]"#)).unwrap();
        assert_eq!(plain[0].internet_bytes_received, None);
        // Old-style replies don't serialize the split fields.
        assert!(!serde_json::to_string(&plain[0]).unwrap().contains("internet"));
    }

    #[test]
    fn spans_map_to_command_days_and_filters() {
        assert_eq!(HistorySpan::Last24Hours.days(), 1);
        assert!(HistorySpan::Last24Hours.is_hourly());
        assert!(!HistorySpan::Last7Days.is_hourly());

        let now = DateTime::parse_from_rfc3339("2026-12-27T13:30:00Z").unwrap().with_timezone(&Utc);
        // 7 days back from Dec 27 is Dec 20.
        let days = vec![
            entry("ALL", "2026-12-18", 5, 1),
            entry("ALL", "2026-12-20", 6, 1),
            entry("ALL", "2026-12-27", 7, 1),
            entry("ALL", "not-a-date", 8, 1),
        ];
        let kept = filter_entries_for_span(days, HistorySpan::Last7Days, now);
        let periods: Vec<&str> = kept.iter().map(|e| e.period.as_str()).collect();
        assert_eq!(periods, vec!["2026-12-20", "2026-12-27", "not-a-date"]);
        // Other spans keep everything.
        assert_eq!(filter_entries_for_span(vec![entry("ALL", "2026-12-18", 1, 1)], HistorySpan::Last30Days, now).len(), 1);
    }

    #[test]
    fn twelve_months_is_measured_from_the_first_of_the_month_eleven_months_back() {
        let now = DateTime::parse_from_rfc3339("2026-12-27T13:30:00Z").unwrap().with_timezone(&Utc);
        let days = days_back(HistorySpan::Last12Months, now);
        // 2026-01-01 to 2026-12-27 is 360 days.
        assert_eq!(days, 360);
        assert_eq!(days_back(HistorySpan::Last90Days, now), 90);
        // January wraps to the previous year: Jan 10 2026 starts at Feb 1 2025 (343 days).
        let jan = DateTime::parse_from_rfc3339("2026-01-10T08:00:00Z").unwrap().with_timezone(&Utc);
        assert_eq!(days_back(HistorySpan::Last12Months, jan), 343);
    }

    #[test]
    fn twelve_months_adds_days_up_per_month() {
        let now = DateTime::parse_from_rfc3339("2026-12-27T13:30:00Z").unwrap().with_timezone(&Utc);
        let days = vec![
            HistoryEntry { internet_bytes_received: Some(4), internet_bytes_sent: Some(1), local_bytes_received: Some(2), local_bytes_sent: Some(1), ..entry("ALL", "2026-11-03", 6, 2) },
            HistoryEntry { internet_bytes_received: Some(3), internet_bytes_sent: Some(1), local_bytes_received: Some(1), local_bytes_sent: Some(1), ..entry("ALL", "2026-11-30", 4, 2) },
            entry("ALL", "2026-12-02", 10, 5),
        ];
        let months = filter_entries_for_span(days, HistorySpan::Last12Months, now);
        assert_eq!(months.len(), 2);
        assert_eq!(months[0].period, "2026-11");
        assert_eq!(months[0].bytes_received, 10);
        assert_eq!(months[0].bytes_sent, 4);
        assert_eq!(months[0].internet_bytes_received, Some(7));
        assert_eq!(months[0].local_bytes_sent, Some(2));
        assert_eq!(months[1].period, "2026-12");
        assert_eq!(months[1].bytes_received, 10);
        assert_eq!(months[1].internet_bytes_received, None, "a month with no split days stays unsplit");
    }

    #[test]
    fn axis_unit_step_and_labels_follow_the_tallest_bar() {
        assert_eq!(chart_unit(512), (1024.0, "KB"));
        assert_eq!(chart_unit(5 * 1024 * 1024), (1024.0 * 1024.0, "MB"));
        assert_eq!(chart_unit(3 * 1024 * 1024 * 1024), (1024.0 * 1024.0 * 1024.0, "GB"));

        assert_eq!(axis_step(1.2), 0.5);
        assert_eq!(axis_step(7.0), 2.0);
        assert_eq!(axis_step(1.7), 0.5);
        assert_eq!(axis_step(3.5), 1.0);
        assert_eq!(axis_step(39.1), 10.0);
        assert_eq!(chart_y_max(39.1), 40.0);
        assert_eq!(chart_y_max(1.7), 2.0);
        assert_eq!(chart_y_max(7.2), 8.0);
        assert_eq!(chart_y_max(0.0), 0.1);

        assert_eq!(format_chart_axis(2.0, "GB"), "2 GB");
        assert_eq!(format_chart_axis(1.5, "GB"), "1.5 GB");
        assert_eq!(format_chart_axis(0.5, "GB"), "0.5 GB");
        assert_eq!(format_chart_axis(0.0, "GB"), "0 GB");
        assert_eq!(format_chart_axis(2.25, "MB"), "2.25 MB");
    }

    #[test]
    fn top_apps_are_sorted_with_shares_of_the_total() {
        let entries = vec![
            TopEntry { process_name: "msedge".into(), total_bytes_received: 3_000, total_bytes_sent: 1_000 },
            TopEntry { process_name: "steam".into(), total_bytes_received: 5_000, total_bytes_sent: 1_000 },
        ];
        let rows = build_top_apps(&entries);
        assert_eq!(rows[0].process_name, "steam");
        assert_eq!(rows[0].total, 6_000);
        assert!((rows[0].share_percent - 60.0).abs() < 0.001);
        assert_eq!(rows[1].process_name, "msedge");
        assert!((rows[1].share_percent - 40.0).abs() < 0.001);
        // Negative counts count as zero; a zero row gets no share unless it's all there is.
        let odd = build_top_apps(&[
            TopEntry { process_name: "empty".into(), total_bytes_received: 0, total_bytes_sent: 0 },
            TopEntry { process_name: "negative".into(), total_bytes_received: -5, total_bytes_sent: 2 },
        ]);
        assert_eq!(odd[0].process_name, "negative");
        assert_eq!(odd[0].bytes_received, 0);
        assert_eq!(odd[0].bytes_sent, 2);
        assert!((odd[0].share_percent - 100.0).abs() < 0.001);
        assert_eq!(odd[1].process_name, "empty");
        assert_eq!(odd[1].share_percent, 0.0);
        let mut all_empty = build_top_apps(&[TopEntry { process_name: "idle".into(), ..TopEntry::default() }]);
        assert_eq!(all_empty.pop().unwrap().share_percent, 0.0);
        // Ties go by name.
        let tied = build_top_apps(&[
            TopEntry { process_name: "zoom".into(), total_bytes_received: 10, total_bytes_sent: 0 },
            TopEntry { process_name: "Amazon".into(), total_bytes_received: 0, total_bytes_sent: 10 },
        ]);
        assert_eq!(tied[0].process_name, "Amazon");
        assert!(build_top_apps(&[]).is_empty());
    }

    #[test]
    fn totals_report_the_split_only_when_the_service_sent_one() {
        let plain = vec![entry("ALL", "2026-12-18T14", 100, 20), entry("ALL", "2026-12-18T15", 5, 1)];
        assert_eq!(totals(&plain), (126, None));
        let split = vec![
            HistoryEntry { internet_bytes_received: Some(70), internet_bytes_sent: Some(10), local_bytes_received: Some(30), local_bytes_sent: Some(10), ..entry("ALL", "2026-12-18T14", 100, 20) },
            entry("ALL", "2026-12-18T15", 5, 1),
        ];
        assert_eq!(totals(&split), (126, Some((80, 40))));
    }
}
