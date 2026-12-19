//! Human-readable byte-rate and byte-volume formatters used across the engine, service and UI.

const KIB: f64 = 1024.0;
const MIB: f64 = 1024.0 * 1024.0;
const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

pub fn format_rate(bytes_per_second: i64) -> String {
    if bytes_per_second < 1024 {
        format!("{bytes_per_second} B/s")
    } else if bytes_per_second < 1024 * 1024 {
        format!("{:.1} KB/s", bytes_per_second as f64 / KIB)
    } else if bytes_per_second < 1024 * 1024 * 1024 {
        format!("{:.1} MB/s", bytes_per_second as f64 / MIB)
    } else {
        format!("{:.2} GB/s", bytes_per_second as f64 / GIB)
    }
}

pub fn format_bytes(bytes: i64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / KIB)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / MIB)
    } else {
        format!("{:.2} GB", bytes as f64 / GIB)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_rates_and_bytes() {
        assert_eq!(format_rate(0), "0 B/s");
        assert_eq!(format_rate(1023), "1023 B/s");
        assert_eq!(format_rate(1536), "1.5 KB/s");
        assert_eq!(format_rate(5 * 1024 * 1024), "5.0 MB/s");
        assert_eq!(format_rate(3 * 1024 * 1024 * 1024), "3.00 GB/s");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.0 MB");
    }
}
