//! Port of `OpenNetLimit.Core.SpeedText` (v1.3.1): reads speeds the way people write them:
//! `800`, `800k`, `2.5 MB/s`, `20 Mbps`. A bare number is in KB/s (or Kbps for bits) and has to be
//! whole; a unit that says its kind wins over the box's; units whose case doesn't say whether it's
//! bits or bytes are flagged as `either_unit` so the command line can ask.

/// Whether a typed speed was meant in bytes or in bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateDisplayUnit {
    BytesPerSecond,
    BitsPerSecond,
}

/// A speed somebody typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypedSpeed {
    pub bytes_per_second: i64,
    pub unit: RateDisplayUnit,
    /// It said its unit, so the one shown beside the box doesn't apply.
    pub has_unit: bool,
    /// The unit has a "b" that could be bits or bytes ("mb/s", "MBPS"), and was read as what the
    /// box is in.
    pub either_unit: bool,
}

fn is_number_char(c: char) -> bool {
    c.is_ascii_digit() || c == '.' || c == ','
}

/// Reads a speed of 0 or more. A bare number is in KB/s, or in Kbps when `unit` is bits, and has
/// to be whole. Decimals take a point or a comma. Anything that isn't clearly a speed is refused.
pub fn try_parse(text: &str, unit: RateDisplayUnit) -> Option<TypedSpeed> {
    let trimmed = text.trim();
    let end = trimmed
        .char_indices()
        .find(|(_, c)| !is_number_char(*c))
        .map(|(i, _)| i)
        .unwrap_or(trimmed.len());
    let number = &trimmed[..end];
    let suffix = trimmed[end..].trim_start();

    let mut unit = unit;
    let mut either = false;
    // The speed, in bytes per second, as mantissa / denominator.
    let unit_num: i128;
    let mut unit_den: i128 = 1;

    let (mantissa, scale): (i128, i128) = if suffix.is_empty() {
        if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let v = number.parse::<i128>().ok()?;
        match unit {
            RateDisplayUnit::BitsPerSecond => {
                unit_num = 1000;
                unit_den = 8;
            }
            RateDisplayUnit::BytesPerSecond => {
                unit_num = 1024;
            }
        }
        (v, 1)
    } else {
        let (new_unit, num, den, is_either) = parse_unit(suffix, unit)?;
        unit = new_unit;
        either = is_either;
        unit_num = num;
        unit_den = den;
        parse_number(number)?
    };

    // value > long.MaxValue / unitBytes  <=>  mantissa * unit_num > i64::MAX * scale * unit_den
    let scaled = mantissa.checked_mul(unit_num)?;
    let limit = (i64::MAX as i128)
        .checked_mul(scale)?
        .checked_mul(unit_den)?;
    if scaled > limit {
        return None;
    }
    let bytes = if mantissa == 0 {
        0
    } else {
        let denominator = scale.checked_mul(unit_den)?;
        (scaled / denominator).max(1) as i64
    };
    Some(TypedSpeed {
        bytes_per_second: bytes,
        unit,
        has_unit: !suffix.is_empty(),
        either_unit: either,
    })
}

/// Parses the suffix after the number, returning (unit, unit numerator, unit denominator, either).
fn parse_unit(suffix: &str, mut unit: RateDisplayUnit) -> Option<(RateDisplayUnit, i128, i128, bool)> {
    // ^(?<prefix>[kKmMgG])?(?<binary>i)?(?<kind>[bB]its?|[bB])?(?<per>/s|/S|/sec|ps|PS)?$
    let bytes = suffix.as_bytes();
    let mut pos = 0usize;

    let prefix = match bytes.get(pos) {
        Some(b'k' | b'K' | b'm' | b'M' | b'g' | b'G') => {
            let c = bytes[pos] as char;
            pos += 1;
            Some(c)
        }
        _ => None,
    };
    let binary = if bytes.get(pos) == Some(&b'i') {
        pos += 1;
        true
    } else {
        false
    };
    let mut kind = "";
    for candidate in ["bits", "bit", "Bits", "Bit", "b", "B"] {
        if suffix[pos..].starts_with(candidate) {
            kind = candidate;
            pos += candidate.len();
            break;
        }
    }
    let mut per = "";
    for candidate in ["/sec", "/s", "/S", "ps", "PS"] {
        if suffix[pos..].starts_with(candidate) {
            per = candidate;
            pos += candidate.len();
            break;
        }
    }
    if pos != bytes.len() {
        return None;
    }

    let kind_is_empty = kind.is_empty();
    if kind_is_empty && (prefix.is_none() || per == "ps" || per == "PS") {
        return None;
    }

    let mut either = false;
    if binary {
        // KiB and MiB are bytes. Mib would be bits by the 1024, which nobody types here.
        if prefix.is_none() || kind != "B" {
            return None;
        }
        unit = RateDisplayUnit::BytesPerSecond;
    } else if kind.len() > 1 {
        unit = RateDisplayUnit::BitsPerSecond;
    } else if kind == "B" && per != "PS" {
        unit = RateDisplayUnit::BytesPerSecond;
    } else if kind == "b" && (per == "ps" || matches!(prefix, Some('K' | 'M' | 'G'))) {
        unit = RateDisplayUnit::BitsPerSecond;
    } else {
        either = !kind_is_empty;
    }

    // "5 b" is a letter short of "5 kb" or "5 Mb". Without a prefix it takes the whole unit.
    if prefix.is_none() && (per.is_empty() || either) {
        return None;
    }

    let thousands = match prefix {
        Some('k' | 'K') => 1u32,
        Some('m' | 'M') => 2,
        Some('g' | 'G') => 3,
        _ => 0,
    };
    let bits = unit == RateDisplayUnit::BitsPerSecond;
    let base: i128 = if bits { 1000 } else { 1024 };
    let mut num: i128 = 1;
    for _ in 0..thousands {
        num = num.checked_mul(base)?;
    }
    let den: i128 = if bits { 8 } else { 1 };
    Some((unit, num, den, either))
}

/// Parses the number part as mantissa / 10^decimals, or None when it isn't a clear number.
fn parse_number(number: &str) -> Option<(i128, i128)> {
    if number.is_empty() {
        return None;
    }
    let Some(at) = number.find(['.', ',']) else {
        if !number.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return number.parse::<i128>().ok().map(|v| (v, 1));
    };
    let before = &number[..at];
    let after = &number[at + 1..];
    // "1.500" is one and a half in English and fifteen hundred in German; only "0.500" can't be thousands.
    if after.len() == 3 && before.trim_matches('0').len() > 0 {
        return None;
    }
    // A second separator or a non-digit stays in and fails the parse.
    if !before.bytes().all(|b| b.is_ascii_digit()) || !after.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if before.is_empty() && after.is_empty() {
        return None;
    }
    let digits = format!("{before}{after}");
    let mantissa = if digits.is_empty() {
        0
    } else {
        digits.parse::<i128>().ok()?
    };
    let scale = 10i128.checked_pow(after.len() as u32)?;
    Some((mantissa, scale))
}

#[cfg(test)]
mod tests {
    use super::*;
    use RateDisplayUnit::{BitsPerSecond as Bits, BytesPerSecond as Bytes};

    fn speed(text: &str, box_unit: RateDisplayUnit) -> Option<(i64, RateDisplayUnit, bool)> {
        try_parse(text, box_unit).map(|s| (s.bytes_per_second, s.unit, s.has_unit))
    }

    #[test]
    fn reads_speeds_with_units() {
        assert_eq!(speed("800", Bytes), Some((819_200, Bytes, false)));
        assert_eq!(speed("800", Bits), Some((100_000, Bits, false)));
        assert_eq!(speed(" 0 ", Bytes), Some((0, Bytes, false)));
        assert_eq!(speed("20 Mbps", Bytes), Some((2_500_000, Bits, true)));
        assert_eq!(speed("20Mbps", Bits), Some((2_500_000, Bits, true)));
        assert_eq!(speed("20 mbps", Bytes), Some((2_500_000, Bits, true)));
        assert_eq!(speed("20 Mb/s", Bytes), Some((2_500_000, Bits, true)));
        assert_eq!(speed("20 Mbit/s", Bytes), Some((2_500_000, Bits, true)));
        assert_eq!(speed("20 mbits/s", Bytes), Some((2_500_000, Bits, true)));
        assert_eq!(speed("800kbps", Bytes), Some((100_000, Bits, true)));
        assert_eq!(speed("1 Gbps", Bytes), Some((125_000_000, Bits, true)));
        assert_eq!(speed("800 bps", Bytes), Some((100, Bits, true)));
        assert_eq!(speed("2.5 MB/s", Bits), Some((2_621_440, Bytes, true)));
        assert_eq!(speed("2.5MB/s", Bytes), Some((2_621_440, Bytes, true)));
        assert_eq!(speed("800 KB/s", Bits), Some((819_200, Bytes, true)));
        assert_eq!(speed("800 kBps", Bits), Some((819_200, Bytes, true)));
        assert_eq!(speed("1 GB/s", Bits), Some((1_073_741_824, Bytes, true)));
        assert_eq!(speed("1 MiB/s", Bits), Some((1_048_576, Bytes, true)));
        assert_eq!(speed("500 B/s", Bits), Some((500, Bytes, true)));
        assert_eq!(speed("500 Bps", Bits), Some((500, Bytes, true)));
        assert_eq!(speed("800 bit/s", Bytes), Some((100, Bits, true)));
        assert_eq!(speed("1 KiBps", Bits), Some((1024, Bytes, true)));
        assert_eq!(speed("20 kbit", Bytes), Some((2500, Bits, true)));
        assert_eq!(speed("20 Mb", Bytes), Some((2_500_000, Bits, true)));
        assert_eq!(speed("20 MB", Bits), Some((20_971_520, Bytes, true)));
        assert_eq!(speed("20 mBps", Bits), Some((20_971_520, Bytes, true)));
        assert_eq!(speed(".5 MB/s", Bytes), Some((524_288, Bytes, true)));
        assert_eq!(speed("800k", Bytes), Some((819_200, Bytes, true)));
        assert_eq!(speed("800k", Bits), Some((100_000, Bits, true)));
        assert_eq!(speed("800k/s", Bytes), Some((819_200, Bytes, true)));
        assert_eq!(speed("20 mb", Bytes), Some((20_971_520, Bytes, true)));
        assert_eq!(speed("20 mb", Bits), Some((2_500_000, Bits, true)));
        assert_eq!(speed("20 mb/s", Bytes), Some((20_971_520, Bytes, true)));
        assert_eq!(speed("20 mb/s", Bits), Some((2_500_000, Bits, true)));
        assert_eq!(speed("20 MBPS", Bytes), Some((20_971_520, Bytes, true)));
        assert_eq!(speed("20 MBPS", Bits), Some((2_500_000, Bits, true)));
        assert_eq!(speed("1 bps", Bytes), Some((1, Bits, true)));
        assert_eq!(speed("0 Mbps", Bytes), Some((0, Bits, true)));
        assert_eq!(speed("0.0 MB/s", Bytes), Some((0, Bytes, true)));
        assert_eq!(speed("0800", Bytes), Some((819_200, Bytes, false)));
        assert_eq!(speed("20\u{3000}Mbps", Bytes), Some((2_500_000, Bits, true)));
        assert_eq!(speed("20\u{00A0}Mbps", Bytes), Some((2_500_000, Bits, true)));
        assert_eq!(speed("9223372036854775807 B/s", Bytes), Some((i64::MAX, Bytes, true)));
        assert_eq!(speed("0.500 MB/s", Bytes), Some((524_288, Bytes, true)));
        assert_eq!(speed("0,500 MB/s", Bytes), Some((524_288, Bytes, true)));
        assert_eq!(speed(".500 MB/s", Bytes), Some((524_288, Bytes, true)));
        assert_eq!(speed("1.50 MB/s", Bytes), Some((1_572_864, Bytes, true)));
        assert_eq!(speed("1,50 MB/s", Bytes), Some((1_572_864, Bytes, true)));
        assert_eq!(speed("1.5000 MB/s", Bytes), Some((1_572_864, Bytes, true)));
        assert_eq!(speed("5. MB/s", Bytes), Some((5_242_880, Bytes, true)));
    }

    #[test]
    fn says_when_a_unit_could_be_bits_or_bytes() {
        for (text, either) in [
            ("20 mb", true),
            ("20 mb/s", true),
            ("20 MBPS", true),
            ("20 kb/s", true),
            ("20 mbps", false),
            ("20 Mb/s", false),
            ("20 MB/s", false),
            ("20 mbit", false),
            ("800k", false),
            ("800", false),
        ] {
            for unit in [Bytes, Bits] {
                let parsed = try_parse(text, unit).unwrap_or_else(|| panic!("{text}"));
                assert_eq!(parsed.either_unit, either, "{text}");
            }
        }
    }

    #[test]
    fn refuses_what_isnt_a_speed() {
        for text in [
            "", " ", "-5", "-5 Mbps", "1.5", "1,000", "abc", "12a", "1e3", "Mbps", ". MB/s",
            "1.2.3 MB/s", "1.000,5 MB/s", "5 TB/s", "5/s", "5 Mibps", "5 Mbps down",
            "9007199254740993", "9007199254740993 KB/s", "9223372036854775808 B/s",
            "8589934592 GB/s", "\t", "+5", "+5 Mbps", "\u{2212}5 Mbps", "1e3 KB/s", "0x10",
            "1,5.2 MB/s", "1..5 MB/s", "1,048,576 KB/s", "1 500 KB/s", "5-10 MB/s", "5 MB/s.",
            "5 MB/", "5 MBs", "20 KBIT", "20 kib/s", "20 iB/s", "\u{FF12}\u{FF10}",
            "\u{FF12}\u{FF10} Mbps", "2\u{FF10} Mbps", "2\u{FF0E}5 MB/s", "\u{0665} MB/s",
            "5\u{00B2} MB/s", "C:/", "C:/20", "20C:/", "20 C:/", "/20", "20/",
            "99999999999999999999999999999999 GB/s", "5 b", "5b", "5 b/s", "5 B", "5 BPS",
            "5 bit", "5 bits", "20 Mps", "20 kps", "1,500", "1.500", "1,500 KB/s", "1.500 KB/s",
            "1,500 MB/s", "1.500 MB/s", "1500,500 KB/s", "1500.500 KB/s", "1,048,576 KB/s",
            "1.048.576 KB/s",
        ] {
            assert!(try_parse(text, Bytes).is_none(), "bytes: {text:?}");
            if text != "9007199254740993" {
                assert!(try_parse(text, Bits).is_none(), "bits: {text:?}");
            }
        }
    }
}
