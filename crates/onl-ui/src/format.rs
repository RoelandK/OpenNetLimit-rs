//! Pure text/number helpers shared by the view-model modules: limit parsing and formatting.

pub const BYTES_PER_KB: i64 = 1024;
pub const BYTES_PER_MB: i64 = 1024 * 1024;

/// Parses a whole, non-negative number of KB/s that still fits once multiplied by 1024.
/// Matches `SetLimitDialog.TryParseKBps` (digits only, surrounding spaces trimmed).
pub fn parse_kbps(text: &str) -> Option<i64> {
    let trimmed = text.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let value: i64 = trimmed.parse().ok()?;
    if value > i64::MAX / BYTES_PER_KB {
        return None;
    }
    Some(value)
}

/// Whole units, rounded up so a limit set in bytes never shows as none. 0 for none.
pub fn units(bytes: i64, unit: i64) -> i64 {
    if bytes <= 0 || unit <= 0 {
        0
    } else {
        (bytes.saturating_add(unit - 1)) / unit
    }
}

/// The limit box text: whole KB/s rounded up, empty for no limit.
pub fn kilobytes_text(bytes: i64) -> String {
    if bytes > 0 {
        units(bytes, BYTES_PER_KB).to_string()
    } else {
        String::new()
    }
}

/// A rate in a dialog's KB/s. Anything above 0 shows as at least 1.
pub fn kilobytes_for_display(bytes: i64) -> i64 {
    if bytes <= 0 {
        0
    } else {
        (bytes / BYTES_PER_KB).max(1)
    }
}

/// Reads a whole number of units. Text that still reads as `original_bytes` keeps that exact
/// value, so saving a form you didn't change doesn't round it. An empty box means 0.
pub fn try_bytes(text: &str, unit: i64, original_bytes: i64) -> Option<i64> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Some(0);
    }
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let value: i64 = trimmed.parse().ok()?;
    if value > i64::MAX / unit {
        return None;
    }
    if original_bytes > 0 && trimmed == units(original_bytes, unit).to_string() {
        Some(original_bytes)
    } else {
        Some(value * unit)
    }
}

/// Y axis label for the live throughput chart.
pub fn format_rate_axis(bytes_per_second: f64) -> String {
    let v = bytes_per_second.max(0.0);
    if v >= 1024.0 * 1024.0 {
        format!("{:.0} MB/s", v / (1024.0 * 1024.0))
    } else if v >= 1024.0 {
        format!("{:.0} KB/s", v / 1024.0)
    } else {
        format!("{v:.0} B/s")
    }
}

/// Y axis label for the history chart (values are in MB).
pub fn format_history_axis(megabytes: f64) -> String {
    let v = megabytes.max(0.0);
    if v >= 1024.0 {
        format!("{:.1} GB", v / 1024.0)
    } else {
        format!("{v:.0} MB")
    }
}

/// Turns a KB/s box into bytes per second, or `None` when the text isn't a valid number.
pub fn kbps_to_bytes(text: &str) -> Option<i64> {
    parse_kbps(text).map(|kb| kb * BYTES_PER_KB)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kbps_boxes() {
        assert_eq!(parse_kbps("0"), Some(0));
        assert_eq!(parse_kbps(" 512 "), Some(512));
        assert_eq!(parse_kbps(""), None);
        assert_eq!(parse_kbps("-5"), None);
        assert_eq!(parse_kbps("1.5"), None);
        assert_eq!(parse_kbps("fast"), None);
        assert_eq!(parse_kbps("+5"), None);
        assert_eq!(parse_kbps(&i64::MAX.to_string()), None);
    }

    #[test]
    fn rounds_units_up_and_keeps_exact_bytes() {
        assert_eq!(units(0, 1024), 0);
        assert_eq!(units(1, 1024), 1);
        assert_eq!(units(1024, 1024), 1);
        assert_eq!(units(1025, 1024), 2);
        assert_eq!(units(3 * BYTES_PER_MB, BYTES_PER_MB), 3);
        assert_eq!(kilobytes_text(1500), "2");
        assert_eq!(kilobytes_text(0), "");
        assert_eq!(try_bytes("2", 1024, 1500), Some(1500), "unchanged text keeps the exact value");
        assert_eq!(try_bytes("3", 1024, 1500), Some(3072));
        assert_eq!(try_bytes("", 1024, 1500), Some(0));
        assert_eq!(try_bytes("abc", 1024, 0), None);
        assert_eq!(kilobytes_for_display(500), 1);
        assert_eq!(kilobytes_for_display(0), 0);
        assert_eq!(kilobytes_for_display(1_000_000), 976);
    }

    #[test]
    fn formats_axes() {
        assert_eq!(format_rate_axis(512.0), "512 B/s");
        assert_eq!(format_rate_axis(2048.0), "2 KB/s");
        assert_eq!(format_rate_axis(5.0 * 1024.0 * 1024.0), "5 MB/s");
        assert_eq!(format_history_axis(512.0), "512 MB");
        assert_eq!(format_history_axis(2048.0), "2.0 GB");
    }
}
