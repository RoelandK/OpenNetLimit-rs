//! Speed and data-size text: parsing and formatting in bytes/s or bits/s.
//!
//! Speed boxes accept what people type (`800`, `800k`, `2.5 MB/s`, `20 Mbps`, `512 KB/s`,
//! `500 Kbps`) and the speed-unit setting decides what a plain number and every displayed speed
//! mean. Ported from the OpenNetLimit 1.3.1 `SpeedText` class.

/// Bytes in a KB/s (1024, as the engine counts limits).
pub const BYTES_PER_KB: i64 = 1024;
/// Bytes per second in one Kbps: 1,000 bits/s divided by 8.
pub const BYTES_PER_KILOBIT: i64 = 125;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum RateDisplayUnit {
    #[default]
    BytesPerSecond,
    BitsPerSecond,
}

impl RateDisplayUnit {
    pub fn from_bits(bits: bool) -> Self {
        if bits {
            RateDisplayUnit::BitsPerSecond
        } else {
            RateDisplayUnit::BytesPerSecond
        }
    }

    pub fn is_bits(self) -> bool {
        self == RateDisplayUnit::BitsPerSecond
    }

    /// Bytes per second one input unit stands for (KB/s = 1024, Kbps = 125).
    pub fn input_unit_bytes(self) -> i64 {
        if self.is_bits() {
            BYTES_PER_KILOBIT
        } else {
            BYTES_PER_KB
        }
    }

    /// Resource key for the unit label shown beside a speed box.
    pub fn label_key(self) -> &'static str {
        if self.is_bits() {
            "RateUnit_KilobitsPerSecond"
        } else {
            "RateUnit_Kbps"
        }
    }

    pub fn other(self) -> Self {
        match self {
            RateDisplayUnit::BytesPerSecond => RateDisplayUnit::BitsPerSecond,
            RateDisplayUnit::BitsPerSecond => RateDisplayUnit::BytesPerSecond,
        }
    }

    pub fn stored(self) -> &'static str {
        if self.is_bits() {
            "bits"
        } else {
            "bytes"
        }
    }

    pub fn parse(text: &str) -> Self {
        match text.trim().to_ascii_lowercase().as_str() {
            "bits" | "bit" | "bps" | "kbps" | "b" => RateDisplayUnit::BitsPerSecond,
            _ => RateDisplayUnit::BytesPerSecond,
        }
    }
}

/// A speed somebody typed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TypedSpeed {
    pub bytes_per_second: i64,
    /// Whether it was meant in bytes or in bits.
    pub unit: RateDisplayUnit,
    /// It said its unit, so the one shown beside the box doesn't apply.
    pub has_unit: bool,
    /// A "b" that could be bits or bytes (`mb/s`, `MBPS`), read as what the box is in.
    pub either_unit: bool,
}

/// Splits a typed number (`2.5`, `2,5`, `512`) into digits and decimal places.
fn parse_number(number: &str) -> Option<(u128, u32)> {
    if number.is_empty() {
        return None;
    }
    let bytes = number.as_bytes();
    let mut separators = 0usize;
    let mut sep_at = None;
    for (i, b) in bytes.iter().enumerate() {
        if *b == b'.' || *b == b',' {
            separators += 1;
            if sep_at.is_none() {
                sep_at = Some(i);
            }
        } else if !b.is_ascii_digit() {
            return None;
        }
    }
    if separators > 1 {
        return None;
    }
    let (int_part, frac_part) = match sep_at {
        Some(at) => (&number[..at], &number[at + 1..]),
        None => (number, ""),
    };
    if int_part.is_empty() && frac_part.is_empty() {
        return None;
    }
    if sep_at.is_some() {
        // "1.500" is one and a half in English and fifteen hundred in German. Only "0.500"
        // can't be thousands, so a three-digit tail after a non-zero whole number is refused.
        if frac_part.len() == 3 && int_part.bytes().any(|b| b != b'0') {
            return None;
        }
    }
    if frac_part.len() > 12 || int_part.len() > 18 {
        return None;
    }
    let mut value: u128 = 0;
    for b in int_part.bytes().chain(frac_part.bytes()) {
        value = value.checked_mul(10)?.checked_add((b - b'0') as u128)?;
    }
    Some((value, frac_part.len() as u32))
}

/// How many bytes a second one unit named by `suffix` is, and which unit it is.
fn parse_unit(suffix: &str, default_unit: RateDisplayUnit) -> Option<(RateDisplayUnit, u128, bool)> {
    let bytes = suffix.as_bytes();
    let mut i = 0usize;
    let mut prefix: Option<u8> = None;
    let mut prefix_upper = false;
    if let Some(&b) = bytes.first() {
        if matches!(b, b'k' | b'K' | b'm' | b'M' | b'g' | b'G') {
            prefix = Some(b.to_ascii_lowercase());
            prefix_upper = b.is_ascii_uppercase();
            i = 1;
        }
    }
    let mut binary = false;
    if i < bytes.len() && (bytes[i] == b'i' || bytes[i] == b'I') {
        binary = true;
        i += 1;
    }
    // kind: "bits"/"bit" (with b/B) or a single b/B.
    let mut kind: &str = "";
    if i < bytes.len() && (bytes[i] == b'b' || bytes[i] == b'B') {
        if i + 3 <= bytes.len() && &bytes[i + 1..i + 3] == b"it" {
            let end = if i + 4 <= bytes.len() && bytes[i + 3] == b's' { i + 4 } else { i + 3 };
            kind = std::str::from_utf8(&bytes[i..end]).ok()?;
            i = end;
        } else {
            kind = std::str::from_utf8(&bytes[i..i + 1]).ok()?;
            i += 1;
        }
    }
    let per = &suffix[i.min(suffix.len())..];
    if !matches!(per, "" | "/s" | "/S" | "/sec" | "ps" | "PS") {
        return None;
    }
    // "800k" and "800k/s" are a speed. "20 Mps" lost the letter that says bits or bytes.
    if kind.is_empty() && (prefix.is_none() || per == "ps" || per == "PS") {
        return None;
    }
    let mut unit = default_unit;
    let mut either = false;
    let lower_kind = kind.to_ascii_lowercase();
    if binary {
        // KiB and MiB are bytes. "Mib" would be bits by the 1024, which nobody types here.
        if prefix.is_none() || kind != "B" {
            return None;
        }
        unit = RateDisplayUnit::BytesPerSecond;
    } else if lower_kind.len() > 1 {
        unit = RateDisplayUnit::BitsPerSecond;
    } else if kind == "B" && per != "PS" {
        unit = RateDisplayUnit::BytesPerSecond;
    } else if kind == "b" && (per == "ps" || (prefix_upper && prefix.is_some())) {
        unit = RateDisplayUnit::BitsPerSecond;
    } else {
        either = kind.len() > 0;
    }
    // "5 b" is a letter short of "5 kb" or "5 Mb". Without a prefix the unit takes its own
    // prefix-less form: "500 B/s", "800 bps".
    if prefix.is_none() && (per.is_empty() || either) {
        return None;
    }
    let thousands = match prefix {
        Some(b'k') => 1,
        Some(b'm') => 2,
        Some(b'g') => 3,
        _ => 0,
    };
    // Everything is kept in bytes/s * 8 so bits' 1/8 stays exact.
    let mut unit_bytes_times_8: u128 = if unit.is_bits() { 1 } else { 8 };
    for _ in 0..thousands {
        unit_bytes_times_8 *= if unit.is_bits() { 1000 } else { 1024 };
    }
    Some((unit, unit_bytes_times_8, either))
}

/// Reads a speed of 0 or more: `800`, `800k`, `2.5 MB/s`, `20 Mbps`, `512 KB/s`, `500 Kbps`.
/// A bare number is in KB/s, or in Kbps when `unit` is bits, and has to be whole.
pub fn parse_speed(text: &str, unit: RateDisplayUnit) -> Option<TypedSpeed> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let end = trimmed
        .char_indices()
        .find(|(_, c)| !(c.is_ascii_digit() || *c == '.' || *c == ','))
        .map(|(i, _)| i)
        .unwrap_or(trimmed.len());
    let number = &trimmed[..end];
    let suffix = trimmed[end..].trim_start();
    if number.is_empty() {
        return None;
    }
    let (value, frac) = parse_number(number)?;
    let (parsed_unit, unit_bytes_times_8, either, has_unit) = if suffix.is_empty() {
        if number.contains(['.', ',']) {
            // "1.5" in a box for KB/s was more likely meant as MB/s.
            return None;
        }
        let unit_x8 = if unit.is_bits() { 1 * 1000 } else { 8 * 1024 };
        (unit, unit_x8 as u128, false, false)
    } else {
        let (parsed_unit, unit_x8, either) = parse_unit(suffix, unit)?;
        (parsed_unit, unit_x8, either, true)
    };
    // bytes/s = floor(value * unit_bytes / 10^frac), computed exactly in bytes*8.
    let mut denom: u128 = 1;
    for _ in 0..frac {
        denom = denom.checked_mul(10)?;
    }
    let scaled = value.checked_mul(unit_bytes_times_8)?;
    let denom8 = denom.checked_mul(8)?;
    let bytes = scaled / denom8;
    if bytes > i64::MAX as u128 {
        return None;
    }
    let bytes = if value == 0 { 0 } else { (bytes as i64).max(1) };
    Some(TypedSpeed {
        bytes_per_second: bytes,
        unit: parsed_unit,
        has_unit,
        either_unit: either,
    })
}

/// Whole units, rounded up so a limit set in bytes never shows as none. 0 for none.
pub fn units(bytes: i64, unit: i64) -> i64 {
    if bytes <= 0 || unit <= 0 {
        0
    } else {
        (bytes.saturating_add(unit - 1)) / unit
    }
}

/// The limit box text in the chosen unit: whole units rounded up, empty for no limit.
pub fn limit_box_text(bytes: i64, unit: RateDisplayUnit) -> String {
    if bytes > 0 {
        units(bytes, unit.input_unit_bytes()).to_string()
    } else {
        String::new()
    }
}

/// A rate for a dialog box in the chosen unit. Anything above 0 shows as at least 1.
pub fn input_units_for_display(bytes: i64, unit: RateDisplayUnit) -> i64 {
    if bytes <= 0 {
        0
    } else {
        (bytes / unit.input_unit_bytes()).max(1)
    }
}

/// Reads a speed box. Text that still reads as `original_bytes` keeps that exact value, so saving
/// a form you didn't change doesn't round it. An empty box means 0.
pub fn try_bytes(text: &str, unit: RateDisplayUnit, original_bytes: i64) -> Option<i64> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Some(0);
    }
    if original_bytes > 0 && trimmed == units(original_bytes, unit.input_unit_bytes()).to_string() {
        return Some(original_bytes);
    }
    parse_speed(trimmed, unit).map(|speed| speed.bytes_per_second)
}

/// Whether the text in a speed box says its own unit, so the label beside it doesn't apply.
pub fn says_its_unit(text: &str, unit: RateDisplayUnit) -> bool {
    parse_speed(text, unit).is_some_and(|speed| speed.has_unit)
}

/// The speed in the other unit, such as `2.4 MB/s` for `20 Mbps`, or empty for 0 or invalid text.
pub fn in_other_unit(text: &str, unit: RateDisplayUnit) -> String {
    let Some(speed) = parse_speed(text, unit) else {
        return String::new();
    };
    if speed.bytes_per_second == 0 {
        return String::new();
    }
    let other = if speed.has_unit { speed.unit.other() } else { unit.other() };
    format_rate(speed.bytes_per_second, other)
}

/// Live hint under a speed box: "20.0 Mbps = 2.4 MB/s" or empty when there's nothing to show.
pub fn speed_hint(text: &str, unit: RateDisplayUnit) -> String {
    let Some(speed) = parse_speed(text, unit) else {
        return String::new();
    };
    if speed.bytes_per_second == 0 {
        return String::new();
    }
    let shown = if speed.has_unit { speed.unit } else { unit };
    format!(
        "{} = {}",
        format_rate(speed.bytes_per_second, shown),
        format_rate(speed.bytes_per_second, shown.other())
    )
}

/// A human-readable rate in bytes/s or bits/s.
pub fn format_rate(bytes_per_second: i64, unit: RateDisplayUnit) -> String {
    if unit.is_bits() {
        if bytes_per_second <= 0 {
            return "0 bps".to_string();
        }
        let bits = bytes_per_second as f64 * 8.0;
        if bits < 1_000.0 {
            format!("{bits:.0} bps")
        } else if bits < 1_000_000.0 {
            format!("{:.1} Kbps", bits / 1_000.0)
        } else if bits < 1_000_000_000.0 {
            format!("{:.1} Mbps", bits / 1_000_000.0)
        } else {
            format!("{:.2} Gbps", bits / 1_000_000_000.0)
        }
    } else {
        onl_core::format_rate(bytes_per_second)
    }
}

/// Y axis label for the live throughput chart, in the chosen unit.
pub fn format_rate_axis(bytes_per_second: f64, unit: RateDisplayUnit) -> String {
    let clamped = bytes_per_second.max(0.0);
    if unit.is_bits() {
        let bits = clamped * 8.0;
        if bits >= 1_000_000_000.0 {
            format!("{:.1} Gbps", bits / 1_000_000_000.0)
        } else if bits >= 1_000_000.0 {
            format!("{:.0} Mbps", bits / 1_000_000.0)
        } else if bits >= 1_000.0 {
            format!("{:.0} Kbps", bits / 1_000.0)
        } else {
            format!("{bits:.0} bps")
        }
    } else if clamped >= 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1} GB/s", clamped / (1024.0 * 1024.0 * 1024.0))
    } else if clamped >= 1024.0 * 1024.0 {
        format!("{:.0} MB/s", clamped / (1024.0 * 1024.0))
    } else if clamped >= 1024.0 {
        format!("{:.0} KB/s", clamped / 1024.0)
    } else {
        format!("{clamped:.0} B/s")
    }
}

/// Reads a data cap: `50` or `50 MiB` (1024s), `50 MB` (thousands), `2 GB`, `2 GiB`.
/// Text that still reads as `original_bytes` keeps that exact value. Empty means 0.
pub fn try_data_size(text: &str, original_bytes: i64) -> Option<i64> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Some(0);
    }
    if original_bytes > 0 && trimmed == format_data_size(original_bytes) {
        return Some(original_bytes);
    }
    let end = trimmed
        .char_indices()
        .find(|(_, c)| !(c.is_ascii_digit() || *c == '.' || *c == ','))
        .map(|(i, _)| i)
        .unwrap_or(trimmed.len());
    let number = &trimmed[..end];
    let suffix = trimmed[end..].trim();
    let (value, frac) = parse_number(number)?;
    let unit_bytes: u128 = match suffix.to_ascii_lowercase().as_str() {
        "" | "mib" => 1024 * 1024,
        "mb" => 1_000_000,
        "gib" => 1024 * 1024 * 1024,
        "gb" => 1_000_000_000,
        "tib" => 1024 * 1024 * 1024 * 1024,
        "tb" => 1_000_000_000_000,
        "kib" => 1024,
        "kb" => 1_000,
        "b" => 1,
        _ => return None,
    };
    let mut denom: u128 = 1;
    for _ in 0..frac {
        denom = denom.checked_mul(10)?;
    }
    let bytes = value.checked_mul(unit_bytes)?.checked_div(denom)?;
    if bytes > i64::MAX as u128 {
        return None;
    }
    Some(bytes as i64)
}

/// A data cap in its own unit: `2 GiB`, `512 MiB`, `50 MB`, empty for 0.
pub fn format_data_size(bytes: i64) -> String {
    if bytes <= 0 {
        return String::new();
    }
    let b = bytes as u128;
    const KIB: u128 = 1024;
    const MIB: u128 = 1024 * 1024;
    const GIB: u128 = 1024 * 1024 * 1024;
    const TIB: u128 = 1024 * 1024 * 1024 * 1024;
    // Prefer the largest unit the value is a whole multiple of. Binary units first at equal
    // rank so 2 GiB stays GiB, then decimal ones (MB/GB count in thousands) so 2 GB stays GB.
    for (unit, suffix) in [
        (TIB, "TiB"),
        (GIB, "GiB"),
        (1_000_000_000_000u128, "TB"),
        (1_000_000_000, "GB"),
        (MIB, "MiB"),
        (1_000_000, "MB"),
        (KIB, "KiB"),
    ] {
        if b % unit == 0 {
            return format!("{} {suffix}", b / unit);
        }
    }
    if b < 1024 {
        return format!("{bytes} B");
    }
    // Not a whole multiple of any unit: show whole MiB rounded up.
    format!("{} MiB", units(bytes, 1024 * 1024))
}

#[cfg(test)]
mod tests {
    use super::*;

    const B: RateDisplayUnit = RateDisplayUnit::BytesPerSecond;
    const BP: RateDisplayUnit = RateDisplayUnit::BitsPerSecond;

    #[test]
    fn parses_plain_numbers_in_the_box_unit() {
        let speed = parse_speed("512", B).unwrap();
        assert_eq!(speed.bytes_per_second, 512 * 1024);
        assert!(!speed.has_unit);
        let speed = parse_speed(" 500 ", BP).unwrap();
        assert_eq!(speed.bytes_per_second, 500 * 125);
        assert!(!speed.has_unit);
        assert_eq!(parse_speed("0", B).unwrap().bytes_per_second, 0);
        assert_eq!(parse_speed("", B), None);
        assert_eq!(parse_speed("-5", B), None);
        assert_eq!(parse_speed("1.5", B), None, "a decimal bare number was probably meant in MB/s");
        assert_eq!(parse_speed("fast", B), None);
        assert_eq!(parse_speed("+5", B), None);
    }

    #[test]
    fn parses_typed_units_exactly() {
        assert_eq!(parse_speed("20 Mbps", B).unwrap().bytes_per_second, 20 * 125_000);
        assert_eq!(parse_speed("20 Mbps", B).unwrap().unit, BP);
        assert!(parse_speed("20 Mbps", B).unwrap().has_unit);
        assert_eq!(parse_speed("2.5 MB/s", B).unwrap().bytes_per_second, 2_621_440);
        assert_eq!(parse_speed("512 KB/s", B).unwrap().bytes_per_second, 512 * 1024);
        assert_eq!(parse_speed("500 Kbps", B).unwrap().bytes_per_second, 500 * 125);
        assert_eq!(parse_speed("500 kbps", B).unwrap().bytes_per_second, 62_500);
        assert_eq!(parse_speed("1 Gbps", B).unwrap().bytes_per_second, 125_000_000);
        assert_eq!(parse_speed("2.5 MB/s", B).unwrap().unit, B);
        assert_eq!(parse_speed("2,5 MB/s", B).unwrap().bytes_per_second, 2_621_440);
        assert_eq!(parse_speed("1 MiB/s", B).unwrap().bytes_per_second, 1024 * 1024);
        assert_eq!(parse_speed("1 Mib/s", B), None);
        assert_eq!(parse_speed("800k", B).unwrap().bytes_per_second, 800 * 1024);
        assert_eq!(parse_speed("800k", BP).unwrap().bytes_per_second, 800 * 125);
        // Case doesn't say bits from bytes ("mb/s"): read as the box's unit, flagged.
        let either = parse_speed("4 mb/s", B).unwrap();
        assert!(either.either_unit);
        assert_eq!(either.unit, B);
        assert_eq!(either.bytes_per_second, 4 * 1024 * 1024);
        // Nonsense units are refused.
        assert_eq!(parse_speed("5 b", B), None);
        assert_eq!(parse_speed("20 Mps", B), None);
        assert_eq!(parse_speed("5 potatoes", B), None);
        assert_eq!(parse_speed("1.500 MB/s", B), None, "three digits after a separator look like thousands");
        assert_eq!(parse_speed("0.500 MB/s", B).unwrap().bytes_per_second, 524_288);
        // A speed too small for a whole byte is still 1, not 0 (which would mean no limit).
        assert_eq!(parse_speed("1 bps", B).unwrap().bytes_per_second, 1);
        assert_eq!(parse_speed("8 bps", B).unwrap().bytes_per_second, 1);
    }

    #[test]
    fn speed_boxes_keep_unchanged_values_exact() {
        let exact = 1_000_000;
        assert_eq!(try_bytes("977", B, exact), Some(1_000_000), "unchanged text keeps exact bytes");
        assert_eq!(try_bytes("500", B, exact), Some(512_000));
        assert_eq!(try_bytes("20 Mbps", B, exact), Some(2_500_000));
        assert_eq!(try_bytes("", B, exact), Some(0));
        assert_eq!(try_bytes("nope", B, 0), None);
        assert_eq!(limit_box_text(1500, B), "2");
        assert_eq!(limit_box_text(1500, BP), "12");
        assert_eq!(input_units_for_display(500, B), 1);
    }

    #[test]
    fn hints_show_the_other_unit() {
        assert_eq!(in_other_unit("20 Mbps", B), "2.4 MB/s");
        assert_eq!(in_other_unit("2.5 MB/s", B), "21.0 Mbps");
        assert_eq!(in_other_unit("512", B), "4.2 Mbps");
        assert_eq!(in_other_unit("", B), "");
        assert_eq!(in_other_unit("fast", B), "");
        assert_eq!(speed_hint("20 Mbps", B), "20.0 Mbps = 2.4 MB/s");
        assert_eq!(speed_hint("512", B), "512.0 KB/s = 4.2 Mbps");
        assert_eq!(speed_hint("0", B), "");
        assert!(says_its_unit("20 Mbps", B));
        assert!(!says_its_unit("512", B));
        assert!(!says_its_unit("x", B));
    }

    #[test]
    fn formats_rates_and_axes_in_both_units() {
        assert_eq!(format_rate(0, B), "0 B/s");
        assert_eq!(format_rate(0, BP), "0 bps");
        assert_eq!(format_rate(2048, B), "2.0 KB/s");
        assert_eq!(format_rate(2048, BP), "16.4 Kbps");
        assert_eq!(format_rate(2_500_000, BP), "20.0 Mbps");
        assert_eq!(format_rate_axis(2048.0, B), "2 KB/s");
        assert_eq!(format_rate_axis(2_500_000.0, BP), "20 Mbps");
        assert_eq!(format_rate_axis(125_000_000.0, BP), "1.0 Gbps");
    }

    #[test]
    fn data_caps_accept_decimal_and_binary_units() {
        assert_eq!(try_data_size("50", 0), Some(50 * 1024 * 1024));
        assert_eq!(try_data_size("50 MiB", 0), Some(50 * 1024 * 1024));
        assert_eq!(try_data_size("50 MB", 0), Some(50_000_000));
        assert_eq!(try_data_size("2 GB", 0), Some(2_000_000_000));
        assert_eq!(try_data_size("2 GiB", 0), Some(2 * 1024 * 1024 * 1024));
        assert_eq!(try_data_size("1.5 GB", 0), Some(1_500_000_000));
        assert_eq!(try_data_size("", 0), Some(0));
        assert_eq!(try_data_size("lots", 0), None);
        assert_eq!(format_data_size(2 * 1024 * 1024 * 1024), "2 GiB");
        assert_eq!(format_data_size(1024 * 1024), "1 MiB");
        assert_eq!(format_data_size(1_500_000_000), "1500 MB");
        assert_eq!(format_data_size(0), "");
        // Unchanged text keeps the exact byte value.
        assert_eq!(try_data_size("2 GiB", 2 * 1024 * 1024 * 1024), Some(2 * 1024 * 1024 * 1024));
        assert_eq!(try_data_size("3 GiB", 2 * 1024 * 1024 * 1024 + 7), Some(3 * 1024 * 1024 * 1024));
    }
}
