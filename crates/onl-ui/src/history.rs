//! History tab helpers: stats entry shapes, UTC-period to local-time conversion, chart labels and
//! CSV export, ported from `HistoryViewModel.cs`.

use chrono::{Duration, NaiveDate, NaiveDateTime};
use serde::{Deserialize, Serialize};

pub const ALL_PROCESSES: &str = "ALL";
pub const CSV_HEADER: &str = "process_name,period_utc,start_local,end_local,bytes_received,bytes_sent";

/// One row of `STATS_HOURLY` / `STATS_DAILY`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct HistoryEntry {
    pub process_name: String,
    /// "2026-12-18T14" for an hour, "2026-12-18" for a day, both UTC.
    pub period: String,
    pub bytes_received: i64,
    pub bytes_sent: i64,
}

/// One row of `STATS_TOP`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct TopEntry {
    pub process_name: String,
    pub total_bytes_received: i64,
    pub total_bytes_sent: i64,
}

/// When a period the service names starts and ends in the PC's time zone, as local naive times.
/// `offset_seconds` is the local offset from UTC (east positive). `None` when the period isn't one
/// of the two accepted formats.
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

/// The chart's label for a period: the local hour ("09:00"), or the day ("Dec 18").
pub fn format_history_label(period: &str, hourly: bool, offset_seconds: i32) -> String {
    if hourly {
        if let Some((start, _)) = local_span(period, true, offset_seconds) {
            return start.format("%H:%M").to_string();
        }
    } else if let Ok(date) = NaiveDate::parse_from_str(period.trim(), "%Y-%m-%d") {
        return date.format("%b %d").to_string();
    }
    period.to_string()
}

/// The suggested export file name, saying whether the rows are hours or days.
pub fn export_file_name(hourly: bool) -> &'static str {
    if hourly {
        "opennetlimit-history-hourly.csv"
    } else {
        "opennetlimit-history-daily.csv"
    }
}

/// The command line for a history request (`STATS_HOURLY [process]`).
pub fn stats_command(hourly: bool, process: &str) -> String {
    let verb = if hourly { "STATS_HOURLY" } else { "STATS_DAILY" };
    let trimmed = process.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case(ALL_PROCESSES) {
        verb.to_string()
    } else {
        format!("{verb} {trimmed}")
    }
}

/// Parses a stats reply into entries, or `None` when it isn't a list of entries.
pub fn parse_entries(reply: Option<&str>) -> Option<Vec<HistoryEntry>> {
    let text = reply?;
    serde_json::from_str::<Vec<HistoryEntry>>(text).ok()
}

/// Parses a `STATS_TOP` reply into process names for the filter list ("ALL" first).
pub fn parse_top_names(reply: Option<&str>) -> Option<Vec<String>> {
    let text = reply?;
    let entries: Vec<TopEntry> = serde_json::from_str(text).ok()?;
    let mut names = vec![ALL_PROCESSES.to_string()];
    for entry in entries {
        if !entry.process_name.is_empty() && !names.iter().any(|n| n.eq_ignore_ascii_case(&entry.process_name)) {
            names.push(entry.process_name);
        }
    }
    Some(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIVE_BEHIND: i32 = -5 * 3600;
    const HEADER: &str = "process_name,period_utc,start_local,end_local,bytes_received,bytes_sent\r\n";

    fn entry(name: &str, period: &str, received: i64, sent: i64) -> HistoryEntry {
        HistoryEntry { process_name: name.into(), period: period.into(), bytes_received: received, bytes_sent: sent }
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
        assert_eq!(format_history_label("2026-12-18", false, FIVE_BEHIND), "Dec 18");
        assert_eq!(format_history_label("weird", true, FIVE_BEHIND), "weird");
    }

    #[test]
    fn stats_commands_and_parsing() {
        assert_eq!(stats_command(true, "ALL"), "STATS_HOURLY");
        assert_eq!(stats_command(false, "steam"), "STATS_DAILY steam");
        let entries = parse_entries(Some(r#"[{"processName":"steam","period":"2026-12-18T14","bytesReceived":10,"bytesSent":2}]"#)).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].bytes_received, 10);
        assert!(parse_entries(Some(r#"{"error":"x"}"#)).is_none());
        assert!(parse_entries(None).is_none());
        let names = parse_top_names(Some(r#"[{"processName":"steam","totalBytesReceived":5,"totalBytesSent":1},{"processName":"msedge"}]"#)).unwrap();
        assert_eq!(names, vec!["ALL", "steam", "msedge"]);
        assert_eq!(export_file_name(true), "opennetlimit-history-hourly.csv");
    }
}
