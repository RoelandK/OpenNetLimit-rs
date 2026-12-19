//! Small helpers shared by the pipe server, REST router and URL/query handling.

use std::collections::HashMap;

/// Percent-decodes a URL component the way .NET's `Uri.UnescapeDataString` does for the
/// printable ASCII values OpenNetLimit sends (`+` stays `+`; `%XX` becomes the byte).
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_value(bytes[i + 1]), hex_value(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parses a query string (with or without the leading `?`) into a case-insensitive map.
pub fn parse_query(query_string: &str) -> HashMap<String, String> {
    let mut result = HashMap::new();
    let query = query_string.trim_start_matches('?');
    if query.is_empty() {
        return result;
    }
    for pair in query.split('&') {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        let (key, value) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        result.insert(percent_decode(key).to_lowercase(), percent_decode(value));
    }
    result
}

/// `GetInt`: a missing or unparsable value uses the fallback; a number is clamped.
pub fn query_int(query: &HashMap<String, String>, key: &str, fallback: i32, min: i32, max: i32) -> i32 {
    match query.get(&key.to_lowercase()).and_then(|v| v.trim().parse::<i64>().ok()) {
        Some(value) => value.clamp(min as i64, max as i64) as i32,
        None => fallback,
    }
}

/// `GetBool`: `1`, `true` or `yes` (any case).
pub fn query_bool(query: &HashMap<String, String>, key: &str) -> bool {
    match query.get(&key.to_lowercase()) {
        Some(raw) => raw.eq_ignore_ascii_case("1") || raw.eq_ignore_ascii_case("true") || raw.eq_ignore_ascii_case("yes"),
        None => false,
    }
}

/// Expands serde enum error messages with the list of names .NET's converter printed, so
/// clients that show the service's message keep seeing which values work.
pub fn enrich_json_message(message: &str) -> String {
    const ENUMS: &[(&str, &str)] = &[
        ("RuleAction", "Limit, Block, Allow"),
        ("RuleDirection", "Both, Download, Upload"),
        ("QuotaPeriod", "Daily, Weekly, Monthly"),
        ("QuotaAction", "Throttle, Block, WarnOnly"),
        ("TrafficPriority", "Low, Normal, High"),
        ("AskChoice", "Allow, AllowOnce, Block, Limit"),
        ("DayOfWeek", "Sunday, Monday, Tuesday, Wednesday, Thursday, Friday, Saturday"),
        ("GeoIpStatus", "Disabled, PrivateAddress, Unknown, Located, Error"),
        ("ProcessVerificationStatus", "NotConfigured, FileNotFound, AccessDenied, Unknown, Clean, Suspicious, Malicious, Error"),
    ];
    for (name, names) in ENUMS {
        let needle = format!("is not a valid {name}");
        if let Some(pos) = message.find(&needle) {
            let end = pos + needle.len();
            let rest = &message[end..];
            if rest.starts_with(". Use one of:") {
                return message.to_string();
            }
            let mut out = String::with_capacity(message.len() + names.len() + 16);
            out.push_str(&message[..end]);
            out.push_str(". Use one of: ");
            out.push_str(names);
            out.push('.');
            out.push_str(rest);
            return out;
        }
    }
    message.to_string()
}

/// Constant-time byte comparison used for API keys.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= (x ^ y) as usize;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_percent_escapes_but_keeps_plus() {
        assert_eq!(percent_decode("C%3A%5CTools%5Capp.exe"), r"C:\Tools\app.exe");
        assert_eq!(percent_decode("a+b%20c"), "a+b c");
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(percent_decode("%2f%2F"), "//");
    }

    #[test]
    fn query_keys_are_case_insensitive_and_trimmed() {
        let q = parse_query("?Hours=5& processName=Steam.exe &flag&format=CSV");
        assert_eq!(q.get("hours").map(String::as_str), Some("5"));
        assert_eq!(q.get("processname").map(String::as_str), Some("Steam.exe"));
        assert_eq!(q.get("flag").map(String::as_str), Some(""));
        assert_eq!(query_int(&q, "HOURS", 24, 1, 10), 5);
        assert_eq!(query_int(&q, "missing", 5, 1, 10), 5);
        assert!(query_bool(&q, "flag") == false);
    }

    #[test]
    fn json_error_names_the_valid_choices() {
        let err = serde_json::from_str::<onl_core::models::RuleAction>("\"Throttle\"").unwrap_err();
        let enriched = enrich_json_message(&err.to_string());
        assert!(enriched.contains("Limit, Block, Allow"), "{enriched}");
    }

    #[test]
    fn constant_time_compare() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq(b"secret", b"secret2"));
    }
}
