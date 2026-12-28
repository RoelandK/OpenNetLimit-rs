//! Port of `DiagnoseBundle.cs` / `DiagnoseSources.cs`: builds the privacy-safe diagnostics zip
//! for `onl diagnose`, redacting keys, tokens, webhook URLs, emails, user profile names, remote
//! IPs, network names, the PC's name and account SIDs.

use crate::jsonc::{self, Node};
use crate::selftest::o_format;
use crate::zip;
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

pub const VERSION: &str = "1.3.1.0";

const SERVICE_NAME: &str = "OpenNetLimit";
const DRIVER_NAME: &str = "WinDivert";
const UNREADABLE: &str = "(couldn't read, see the warnings)";
const MAX_EVENTS_TEXT: usize = 256 * 1024;
const MAX_SELF_TEST_TEXT: usize = 64 * 1024;
const DATA_FILES: [&str; 5] = [
    "alerts.json",
    "quotas.json",
    "pc-limit.json",
    "ask-mode.json",
    "history.json",
];

const SECRET_KEY_MARKERS: [&str; 16] = [
    "apikey",
    "api_key",
    "api-key",
    "secret",
    "token",
    "password",
    "passwd",
    "pwd",
    "authorization",
    "webhook",
    "credential",
    "privatekey",
    "private_key",
    "private-key",
    "cookie",
    "session",
];
const SECRET_EXACT_KEYS: [&str; 6] = ["key", "auth", "pass", "pin", "sig", "signature"];
const IP_OR_HOST_KEYS: [&str; 9] = [
    "remoteaddress",
    "remoteendpoint",
    "remoteaddressfilter",
    "localaddress",
    "localendpoint",
    "remotehost",
    "ip",
    "ipaddress",
    "host",
];
const DOMAIN_KEYS: [&str; 3] = ["dnsdomainfilter", "domain", "resolveddomain"];
const APP_IDENTITY_KEYS: [&str; 7] = [
    "processname",
    "processpath",
    "servicename",
    "services",
    "appxpackage",
    "name",
    "rulename",
];
const NETWORK_NAME_KEYS: [&str; 1] = ["networknames"];

/// Where a bundle went, what's in it, and what couldn't be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnoseResult {
    pub output_path: String,
    pub entries: Vec<String>,
    pub warnings: Vec<String>,
    /// Things to check or fix on this PC, printed as warnings by `onl diagnose`.
    pub cautions: Vec<String>,
}

// ---------------------------------------------------------------------------------------------
// Local accounts, traffic shapers and driver block events (OpenNetLimit 1.3.1)
// ---------------------------------------------------------------------------------------------

/// Someone's account on this PC: its `DOMAIN\name`, and/or the name of its profile folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalAccount {
    pub name: Option<String>,
    pub profile_folder: Option<String>,
}

/// Other makers' network tools that slow some apps down so another one goes faster.
struct Shaper {
    name: &'static str,
    turn_off: &'static str,
    services: &'static [&'static str],
}

const TRAFFIC_SHAPERS: &[Shaper] = &[
    Shaper {
        name: "Killer networking",
        turn_off: "turn off its prioritization and bandwidth control in Killer Intelligence Center, or in Killer Control Center on an older PC",
        services: &["KNDBWM", "Killer Network Service"],
    },
    Shaper {
        name: "Dell SmartByte",
        turn_off: "turn it off in the SmartByte app, or uninstall SmartByte under Apps in Windows Settings",
        services: &["SmartByte Network Service x64", "RNDBWM"],
    },
    Shaper {
        name: "Lenovo Vantage",
        turn_off: "turn off Network Boost in Lenovo Vantage, if your PC has it",
        services: &["LenovoVantageService"],
    },
    Shaper {
        name: "cFosSpeed",
        turn_off: "turn off traffic shaping from the cFosSpeed icon by the clock",
        services: &["cFosSpeedS"],
    },
];

/// The running traffic shapers named in what `sc query` prints, with the caution text for each.
/// Only what follows each line's first colon counts, so it reads the same in any language.
pub fn traffic_shapers_in(running_services: &str) -> Vec<(String, String)> {
    let running: HashSet<String> = running_services
        .split('\n')
        .map(|line| {
            line.find(':')
                .map(|i| line[i + 1..].trim())
                .unwrap_or("")
                .to_string()
        })
        .collect();
    let mut out = Vec::new();
    for shaper in TRAFFIC_SHAPERS {
        if shaper
            .services
            .iter()
            .any(|s| running.iter().any(|r| r.eq_ignore_ascii_case(s)))
        {
            out.push((
                shaper.name.to_string(),
                format!(
                    "{} is running on this PC. It can hold apps to a low speed whatever OpenNetLimit-RS is set to. To rule it out, {}.",
                    shaper.name, shaper.turn_off
                ),
            ));
        }
    }
    out
}

/// A Code Integrity log entry about a WinDivert driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverBlockEvent {
    pub time_utc: String,
    pub event_id: i32,
    pub policy_name: Option<String>,
    pub policy_id: Option<String>,
    pub file_path: Option<String>,
    /// Whether the event is about OpenNetLimit's copy: true ours, false other, None unknown.
    pub ours: Option<bool>,
}

const DRIVER_BLOCKED: i32 = 3077;
const DRIVER_AUDITED: i32 = 3076;
const DRIVER_POLICY_GUID_A: &str = "8f9cb695-5d48-48d6-a329-7202b44607e3";
const DRIVER_POLICY_GUID_B: &str = "784c4414-79f4-4c32-a6a5-f0fb42a51d0d";

fn known_policy_name(event: &DriverBlockEvent) -> Option<&'static str> {
    let id = event
        .policy_id
        .as_deref()
        .unwrap_or("")
        .trim_matches(|c| c == '{' || c == '}')
        .to_ascii_lowercase();
    if id == DRIVER_POLICY_GUID_A || id == DRIVER_POLICY_GUID_B {
        return Some("The Windows Driver Policy");
    }
    match id.as_str() {
        "d2bda982-ccf6-4344-ac5b-0b44427b6816" => Some("Microsoft's vulnerable driver blocklist"),
        "0283ac0f-fff1-49ae-ada1-8a933130cad6" | "1283ac0f-fff1-49ae-ada1-8a933130cad6" => {
            Some("Smart App Control")
        }
        _ => None,
    }
}

fn is_windows_driver_policy(event: &DriverBlockEvent) -> bool {
    if known_policy_name(event) == Some("The Windows Driver Policy") {
        return true;
    }
    event
        .policy_name
        .as_deref()
        .is_some_and(|n| n.trim().eq_ignore_ascii_case("Windows Driver Policy"))
}

/// Mode of the Windows Driver Policy for the WinDivert driver:
/// `blocking` (event 3077 about our copy), `audit` (event 3076 would block, only watching),
/// or `not active`.
pub fn driver_policy_mode(events: &[DriverBlockEvent]) -> &'static str {
    let ours: Vec<&DriverBlockEvent> = events.iter().filter(|e| e.ours == Some(true)).collect();
    if ours
        .iter()
        .any(|e| e.event_id == DRIVER_BLOCKED && is_windows_driver_policy(e))
    {
        return "blocking";
    }
    if ours
        .iter()
        .any(|e| e.event_id == DRIVER_AUDITED && is_windows_driver_policy(e))
    {
        return "audit";
    }
    "not active"
}

/// One line per event for `driver-block-events.txt`, with no folder names in it.
pub fn describe_driver_blocks(events: &[DriverBlockEvent]) -> String {
    if events.is_empty() {
        return "The Code Integrity log has no events 3033, 3076 or 3077 about WinDivert64.sys.\n"
            .to_string();
    }
    let mut text = String::new();
    for entry in events {
        let what = match entry.event_id {
            DRIVER_BLOCKED => "blocked",
            DRIVER_AUDITED => "would be blocked, but was allowed",
            _ => "signature refused",
        };
        let stamp = entry
            .time_utc
            .replace('T', " ")
            .chars()
            .take(19)
            .collect::<String>();
        text.push_str(&format!(
            "{stamp} UTC  event {}  WinDivert64.sys {what}",
            entry.event_id
        ));
        if entry.event_id != 3033 {
            let policy = known_policy_name(entry)
                .map(str::to_string)
                .or_else(|| {
                    entry
                        .policy_name
                        .as_ref()
                        .map(|n| format!("The App Control policy \"{n}\""))
                })
                .unwrap_or_else(|| "An App Control policy".to_string());
            text.push_str(&format!("  by: {policy}"));
            if let Some(id) = &entry.policy_id {
                text.push_str(&format!(" {id}"));
            }
        }
        let file = match entry.ours {
            Some(true) => "  file: OpenNetLimit-RS's",
            Some(false) => "  file: at another path",
            None => "  file: couldn't be matched",
        };
        text.push_str(file);
        text.push('\n');
    }
    text
}

impl DiagnoseResult {
    pub fn folder(&self) -> String {
        Path::new(&self.output_path)
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
    }
}

// ---------------------------------------------------------------------------------------------
// Paths and names
// ---------------------------------------------------------------------------------------------

pub fn service_data_folder() -> String {
    let base = std::env::var("ProgramData").unwrap_or_default();
    let base = if base.trim().is_empty() {
        r"C:\ProgramData".to_string()
    } else {
        base
    };
    format!("{}\\OpenNetLimit", base.trim_end_matches(['\\', '/']))
}

fn local_user_folder() -> String {
    let base = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let base = if base.trim().is_empty() {
        std::env::temp_dir().to_string_lossy().into_owned()
    } else {
        base
    };
    format!("{}\\OpenNetLimit", base.trim_end_matches(['\\', '/']))
}

/// Where `onl selftest` leaves its last result for the bundle, one per Windows user.
pub fn last_self_test_path() -> String {
    format!("{}\\last-selftest.txt", local_user_folder())
}

/// A new bundle's file name, with the time it was made (UTC).
pub fn new_file_name() -> String {
    format!(
        "opennetlimit-diagnose-{}.zip",
        Utc::now().format("%Y%m%d-%H%M%S")
    )
}

/// `Path.GetFullPath`: absolute against the current directory, with `.` and `..` resolved
/// lexically (the file doesn't need to exist yet).
pub fn absolute_path(path: &str) -> String {
    let p = Path::new(path);
    let joined: PathBuf = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(p)
    };
    let mut out = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                // Don't pop past a root or prefix.
                let can_pop = matches!(out.components().next_back(), Some(Component::Normal(_)));
                if can_pop {
                    out.pop();
                } else if !out.has_root() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out.to_string_lossy().into_owned()
}

fn windows_dir() -> String {
    let from_env = std::env::var("SystemRoot")
        .ok()
        .or_else(|| std::env::var("WINDIR").ok())
        .unwrap_or_default();
    let trimmed = from_env.trim().trim_end_matches(['\\', '/']);
    if trimmed.is_empty() {
        r"C:\Windows".to_string()
    } else {
        trimmed.to_string()
    }
}

fn system_dir() -> String {
    format!(r"{}\System32", windows_dir())
}

// ---------------------------------------------------------------------------------------------
// Redaction text
// ---------------------------------------------------------------------------------------------

fn char_at(s: &str, i: usize) -> Option<char> {
    s.get(i..)?.chars().next()
}

fn starts_with_ci(input: &str, i: usize, lit: &str) -> bool {
    match input.as_bytes().get(i..i + lit.len()) {
        Some(slice) => slice.eq_ignore_ascii_case(lit.as_bytes()),
        None => false,
    }
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

type Redactor = fn(&str, usize) -> Option<(usize, String)>;

fn run_redactor(input: &str, redactor: Redactor) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if let Some((end, replacement)) = redactor(input, i) {
            out.push_str(&replacement);
            i = end;
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn redact_bearer_at(input: &str, i: usize) -> Option<(usize, String)> {
    const BEARER: &str = "Bearer";
    if !starts_with_ci(input, i, BEARER) {
        return None;
    }
    let mut j = i + BEARER.len();
    let first = char_at(input, j)?;
    if !first.is_whitespace() {
        return None;
    }
    while let Some(c) = char_at(input, j) {
        if c.is_whitespace() {
            j += c.len_utf8();
        } else {
            break;
        }
    }
    let token_start = j;
    while let Some(c) = char_at(input, j) {
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~' | '+' | '/') {
            j += c.len_utf8();
        } else {
            break;
        }
    }
    if j == token_start {
        return None;
    }
    while input.as_bytes().get(j) == Some(&b'=') {
        j += 1;
    }
    Some((j, format!("{}[REDACTED]", &input[i..token_start])))
}

#[derive(Clone, Copy)]
enum Keyword {
    Literal(&'static str),
    ApiKey,
    PrivateKey,
    Webhook,
}

const SECRET_KEYWORDS: [Keyword; 12] = [
    Keyword::ApiKey,
    Keyword::Literal("x-opennetlimit-key"),
    Keyword::Literal("authorization"),
    Keyword::Literal("secret"),
    Keyword::Literal("token"),
    Keyword::Literal("password"),
    Keyword::Literal("passwd"),
    Keyword::Literal("pwd"),
    Keyword::Literal("credential"),
    Keyword::PrivateKey,
    Keyword::Literal("cookie"),
    Keyword::Webhook,
];

fn match_keyword(input: &str, i: usize, keyword: Keyword) -> Option<usize> {
    match keyword {
        Keyword::Literal(lit) => {
            if starts_with_ci(input, i, lit) {
                Some(i + lit.len())
            } else {
                None
            }
        }
        Keyword::ApiKey => {
            if !starts_with_ci(input, i, "api") {
                return None;
            }
            let mut j = i + 3;
            if matches!(input.as_bytes().get(j), Some(b'_' | b'-')) {
                j += 1;
            }
            if starts_with_ci(input, j, "key") {
                Some(j + 3)
            } else {
                None
            }
        }
        Keyword::PrivateKey => {
            if !starts_with_ci(input, i, "private") {
                return None;
            }
            let mut j = i + 7;
            if matches!(input.as_bytes().get(j), Some(b'_' | b'-')) {
                j += 1;
            }
            if starts_with_ci(input, j, "key") {
                Some(j + 3)
            } else {
                None
            }
        }
        Keyword::Webhook => {
            if !starts_with_ci(input, i, "webhook") {
                return None;
            }
            let j = i + 7;
            if starts_with_ci(input, j, "url") {
                Some(j + 3)
            } else {
                Some(j)
            }
        }
    }
}

fn redact_secret_assignment_at(input: &str, i: usize) -> Option<(usize, String)> {
    for keyword in SECRET_KEYWORDS {
        let Some(after_keyword) = match_keyword(input, i, keyword) else {
            continue;
        };
        let mut k = after_keyword;
        if input.as_bytes().get(k) == Some(&b'"') {
            k += 1;
        }
        while let Some(c) = char_at(input, k) {
            if c.is_whitespace() {
                k += c.len_utf8();
            } else {
                break;
            }
        }
        match input.as_bytes().get(k) {
            Some(b':') | Some(b'=') => k += 1,
            _ => continue,
        }
        while let Some(c) = char_at(input, k) {
            if c.is_whitespace() {
                k += c.len_utf8();
            } else {
                break;
            }
        }
        if input.as_bytes().get(k) == Some(&b'"') {
            k += 1;
        }
        let value_start = k;
        let mut value_end = value_start;
        while let Some(c) = char_at(input, value_end) {
            if c.is_whitespace() || matches!(c, '"' | ',' | ';' | '\'' | '}' | ']') {
                break;
            }
            value_end += c.len_utf8();
        }
        if value_end == value_start {
            continue;
        }
        return Some((
            value_end,
            format!("{}[REDACTED]", &input[i..value_start]),
        ));
    }
    None
}

fn redact_webhook_url_at(input: &str, i: usize) -> Option<(usize, String)> {
    if i > 0 {
        if let Some(prev) = input[..i].chars().next_back() {
            if is_word_char(prev) {
                return None;
            }
        }
    }
    let scheme_len = if starts_with_ci(input, i, "https://") {
        5
    } else if starts_with_ci(input, i, "http://") {
        4
    } else {
        return None;
    };
    let mut end = i + scheme_len + 3;
    while let Some(c) = char_at(input, end) {
        if c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>') {
            break;
        }
        end += c.len_utf8();
    }
    let candidate = &input[i..end];
    if !candidate.to_ascii_lowercase().contains("hook") {
        return None;
    }
    let scheme = input[i..i + scheme_len].to_ascii_lowercase();
    let rest = &input[i + scheme_len + 3..end];
    let host_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let host = &rest[..host_end];
    let replacement = if host.is_empty() {
        "[REDACTED]".to_string()
    } else {
        format!("{scheme}://[REDACTED-HOST]/[REDACTED]")
    };
    Some((end, replacement))
}

const QUERY_TOKEN_KEYWORDS: [&str; 8] = [
    "token", "key", "sig", "secret", "code", "auth", "pass", "pwd",
];
// "session" is in the C# keyword list too.
const QUERY_TOKEN_KEYWORD_SESSION: &str = "session";

fn redact_query_token_at(input: &str, i: usize) -> Option<(usize, String)> {
    let b = *input.as_bytes().get(i)?;
    if b != b'?' && b != b'&' {
        return None;
    }
    let is_terminator = |c: char| matches!(c, '=' | '&' | '#' | '"' | '\'' | '<' | '>') || c.is_whitespace();
    let mut j = i + 1;
    while let Some(c) = char_at(input, j) {
        if is_terminator(c) {
            break;
        }
        j += c.len_utf8();
    }
    if input.as_bytes().get(j) != Some(&b'=') {
        return None;
    }
    let name = input[i + 1..j].to_ascii_lowercase();
    let has_keyword = QUERY_TOKEN_KEYWORDS.iter().any(|k| name.contains(k))
        || name.contains(QUERY_TOKEN_KEYWORD_SESSION);
    if !has_keyword {
        return None;
    }
    let value_terminator = |c: char| matches!(c, '&' | '#' | '"' | '\'' | '<' | '>') || c.is_whitespace();
    let mut k = j + 1;
    while let Some(c) = char_at(input, k) {
        if value_terminator(c) {
            break;
        }
        k += c.len_utf8();
    }
    if k == j + 1 {
        return None;
    }
    Some((k, format!("{}[REDACTED]", &input[i..=j])))
}

fn redact_email_at(input: &str, i: usize) -> Option<(usize, String)> {
    let is_local = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-');
    let is_label = |c: char| c.is_ascii_alphanumeric() || c == '-';
    let mut j = i;
    while let Some(c) = char_at(input, j) {
        if is_local(c) {
            j += 1;
        } else {
            break;
        }
    }
    if j == i || input.as_bytes().get(j) != Some(&b'@') {
        return None;
    }
    let domain_start = j + 1;
    let mut pos = domain_start;
    while let Some(c) = char_at(input, pos) {
        if is_label(c) {
            pos += 1;
        } else {
            break;
        }
    }
    if pos == domain_start {
        return None;
    }
    let mut segments: Vec<(usize, usize)> = vec![(domain_start, pos)];
    loop {
        if input.as_bytes().get(pos) != Some(&b'.') {
            break;
        }
        let label_start = pos + 1;
        let mut p = label_start;
        while let Some(c) = char_at(input, p) {
            if is_label(c) {
                p += 1;
            } else {
                break;
            }
        }
        if p == label_start {
            break;
        }
        segments.push((label_start, p));
        pos = p;
    }
    for (start, end) in segments.iter().skip(1).rev() {
        let label = &input[*start..*end];
        if label.len() >= 2 && label.chars().all(|c| c.is_ascii_alphabetic()) {
            return Some((*end, "[REDACTED-EMAIL]".to_string()));
        }
    }
    None
}

fn redact_user_profile_at(input: &str, i: usize) -> Option<(usize, String)> {
    let first = *input.as_bytes().get(i)?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if input.as_bytes().get(i + 1) != Some(&b':') {
        return None;
    }
    let mut j = i + 2;
    let slashes_start = j;
    while matches!(input.as_bytes().get(j), Some(b'\\' | b'/')) {
        j += 1;
    }
    if j == slashes_start || !starts_with_ci(input, j, "users") {
        return None;
    }
    j += 5;
    let sep_start = j;
    while matches!(input.as_bytes().get(j), Some(b'\\' | b'/')) {
        j += 1;
    }
    if j == sep_start {
        return None;
    }
    let username_start = j;
    while let Some(c) = char_at(input, j) {
        if matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\r' | '\n') {
            break;
        }
        j += c.len_utf8();
    }
    if j == username_start {
        return None;
    }
    Some((j, format!("{}<user>", &input[i..username_start])))
}

fn redact_computer_line_at(input: &str, i: usize) -> Option<(usize, String)> {
    let at_line_start = i == 0 || input.as_bytes()[i - 1] == b'\n';
    if !at_line_start {
        return None;
    }
    let mut j = i;
    while matches!(input.as_bytes().get(j), Some(b' ' | b'\t')) {
        j += 1;
    }
    if !starts_with_ci(input, j, "Computer:") {
        return None;
    }
    j += 9;
    while matches!(input.as_bytes().get(j), Some(b' ' | b'\t')) {
        j += 1;
    }
    let prefix_end = j;
    let mut k = j;
    while let Some(c) = char_at(input, k) {
        if c == '\r' || c == '\n' {
            break;
        }
        k += c.len_utf8();
    }
    if k == prefix_end {
        return None;
    }
    Some((k, format!("{}[REDACTED-PC]", &input[i..prefix_end])))
}

fn redact_account_sid_at(input: &str, i: usize) -> Option<(usize, String)> {
    if i > 0 {
        if let Some(prev) = input[..i].chars().next_back() {
            if is_word_char(prev) {
                return None;
            }
        }
    }
    // People's accounts: S-1-5-21 on a domain or local PC, and S-1-12-1 for a work or school account.
    let prefix = if starts_with_ci(input, i, "S-1-5-21") {
        "S-1-5-21"
    } else if starts_with_ci(input, i, "S-1-12-1") {
        "S-1-12-1"
    } else {
        return None;
    };
    let mut j = i + prefix.len();
    let mut groups = 0;
    loop {
        if input.as_bytes().get(j) != Some(&b'-') {
            break;
        }
        let digits_start = j + 1;
        let mut p = digits_start;
        while matches!(input.as_bytes().get(p), Some(b'0'..=b'9')) {
            p += 1;
        }
        if p == digits_start {
            break;
        }
        groups += 1;
        j = p;
    }
    if groups == 0 {
        return None;
    }
    Some((j, format!("{prefix}-[REDACTED]")))
}

fn replace_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return haystack.to_string();
    }
    let mut out = String::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if starts_with_ci(haystack, i, needle) {
            out.push_str(replacement);
            i += needle.len();
        } else {
            let ch = haystack[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn redact_this_pc(text: &str) -> String {
    let mut result = text.to_string();
    let user = std::env::var("USERNAME").unwrap_or_default();
    let domain = std::env::var("USERDOMAIN").unwrap_or_default();
    if !user.is_empty() {
        let account = format!("{domain}\\{user}");
        result = replace_case_insensitive(&result, &account, "[REDACTED-ACCOUNT]");
    }
    let machine = std::env::var("COMPUTERNAME").unwrap_or_default();
    if machine.chars().count() >= 3 {
        let mut out = String::with_capacity(result.len());
        let mut i = 0;
        while i < result.len() {
            let before_ok = match result[..i].chars().next_back() {
                Some(c) => !(c.is_alphanumeric() || c == '-'),
                None => true,
            };
            if before_ok && starts_with_ci(&result, i, &machine) {
                let end = i + machine.len();
                let after_ok = match result[end..].chars().next() {
                    Some(c) => !(c.is_alphanumeric() || c == '-'),
                    None => true,
                };
                if after_ok {
                    out.push_str("[REDACTED-PC]");
                    i = end;
                    continue;
                }
            }
            let ch = result[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        result = out;
    }
    result
}

fn is_account_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '.'
}

/// Takes every account's `DOMAIN\name` out as `[REDACTED-ACCOUNT]`, and any name that's a folder
/// after a slash (`\Dana.OFFICE\`, `/José/`) out as `<user>`, in text or JSON. Longest names
/// first, so `Dana.OFFICE` isn't cut to `Dana`; JSON escapes and doubled backslashes are matched.
pub fn redact_accounts(input: &str, accounts: &[LocalAccount]) -> String {
    let mut domains: Vec<String> = vec!["[REDACTED-PC]".to_string()];
    let mut names: Vec<String> = Vec::new();
    for account in accounts {
        if let Some(folder) = &account.profile_folder {
            if !folder.is_empty() {
                names.push(folder.clone());
            }
        }
        if let Some(full) = &account.name {
            if let Some((domain, name)) = full.split_once('\\') {
                if !domain.is_empty() {
                    domains.push(domain.to_string());
                }
                if !name.is_empty() {
                    names.push(name.to_string());
                }
            }
        }
    }
    let add_json_escaped = |list: &mut Vec<String>, word: &str| {
        let encoded: String = word
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_string()
                } else {
                    let mut buf = [0u16; 2];
                    let units = c.encode_utf16(&mut buf);
                    units.iter().map(|u| format!("\\u{:04X}", u)).collect()
                }
            })
            .collect();
        if encoded != word {
            list.push(encoded);
        }
    };
    let domain_snapshot = domains.clone();
    for d in &domain_snapshot {
        add_json_escaped(&mut domains, d);
    }
    let name_snapshot = names.clone();
    for n in &name_snapshot {
        add_json_escaped(&mut names, n);
    }
    // "\n" in JSON is a line break, not an account called n.
    names.retain(|n| n.chars().count() >= 2);
    if names.is_empty() {
        return input.to_string();
    }
    let sort_longest = |list: &mut Vec<String>| {
        list.sort_by(|a, b| b.chars().count().cmp(&a.chars().count()));
        list.dedup();
    };
    sort_longest(&mut domains);
    sort_longest(&mut names);

    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    'outer: while i < input.len() {
        let rest = &input[i..];
        let ch = rest.chars().next().unwrap();
        // Domain branch: domain then one or more slashes then a name, with word boundaries.
        let before_ok = match input[..i].chars().next_back() {
            Some(prev) => !is_account_word_char(prev) && prev != '-',
            None => true,
        };
        if before_ok {
            for domain in &domains {
                if !starts_with_ci(rest, 0, domain) {
                    continue;
                }
                let after_domain = i + domain.len();
                let mut j = after_domain;
                let bytes = input.as_bytes();
                let slash_start = j;
                while matches!(bytes.get(j), Some(b'\\') | Some(b'/')) {
                    j += 1;
                }
                if j == slash_start {
                    continue;
                }
                for name in &names {
                    if input[j..].len() < name.len() || !starts_with_ci(input, j, name) {
                        continue;
                    }
                    let end = j + name.len();
                    let boundary_ok = match input[end..].chars().next() {
                        Some(next) => !(next.is_alphanumeric() || next == '_'),
                        None => true,
                    };
                    if boundary_ok {
                        out.push_str("[REDACTED-ACCOUNT]");
                        i = end;
                        continue 'outer;
                    }
                }
            }
        }
        // Slash branch: a name right after a slash becomes <user>.
        if ch == '\\' || ch == '/' {
            let bytes = input.as_bytes();
            let slash_start = i;
            let mut j = i;
            while matches!(bytes.get(j), Some(b'\\') | Some(b'/')) {
                j += 1;
            }
            let mut matched = false;
            for name in &names {
                if input[j..].len() < name.len() || !starts_with_ci(input, j, name) {
                    continue;
                }
                let end = j + name.len();
                let boundary_ok = match input[end..].chars().next() {
                    Some(next) => !(next.is_alphanumeric() || next == '_'),
                    None => true,
                };
                if boundary_ok {
                    out.push_str(&input[slash_start..j]);
                    out.push_str("<user>");
                    i = end;
                    matched = true;
                    break;
                }
            }
            if matched {
                continue;
            }
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_ipv4_at(input: &str, i: usize) -> Option<(usize, String)> {
    if i > 0 {
        if let Some(prev) = input[..i].chars().next_back() {
            if is_word_char(prev) {
                return None;
            }
        }
    }
    if !input.as_bytes().get(i)?.is_ascii_digit() {
        return None;
    }
    let mut j = i;
    for octet_index in 0..4 {
        let start = j;
        while matches!(input.as_bytes().get(j), Some(b'0'..=b'9')) {
            j += 1;
        }
        let digits = j - start;
        if digits == 0 || digits > 3 {
            return None;
        }
        let value: u32 = input[start..j].parse().ok()?;
        if value > 255 {
            return None;
        }
        if octet_index < 3 {
            if input.as_bytes().get(j) != Some(&b'.') {
                return None;
            }
            j += 1;
        }
    }
    // Word boundary at the end: no trailing word character.
    if let Some(next) = char_at(input, j) {
        if is_word_char(next) {
            return None;
        }
    }
    let text = &input[i..j];
    if text == "127.0.0.1" || text == "0.0.0.0" {
        Some((j, text.to_string()))
    } else {
        Some((j, "[REDACTED-IP]".to_string()))
    }
}

fn redact_ipv6_at(input: &str, i: usize) -> Option<(usize, String)> {
    if i > 0 {
        if let Some(prev) = input[..i].chars().next_back() {
            if prev.is_ascii_alphanumeric() || prev == ':' {
                return None;
            }
        }
    }
    let first = input.as_bytes().get(i)?;
    if !(first.is_ascii_hexdigit() || *first == b':') {
        return None;
    }
    let mut end = i;
    while let Some(c) = char_at(input, end) {
        if c.is_ascii_hexdigit() || c == ':' || c == '.' {
            end += 1;
        } else {
            break;
        }
    }
    if let Some(next) = char_at(input, end) {
        if next.is_ascii_alphanumeric() || next == ':' {
            return None;
        }
    }
    let mut trimmed_end = end;
    while trimmed_end > i && input.as_bytes()[trimmed_end - 1] == b'.' {
        trimmed_end -= 1;
    }
    let text = &input[i..trimmed_end];
    if text.matches(':').count() < 2 {
        return None;
    }
    if text.parse::<std::net::Ipv6Addr>().is_err() {
        return None;
    }
    if text == "::1" || text == "::" {
        Some((trimmed_end, text.to_string()))
    } else {
        Some((trimmed_end, "[REDACTED-IP]".to_string()))
    }
}

/// Redacts API keys, tokens, webhook addresses, query-string secrets, emails, Windows profile
/// names, the PC's name and account SIDs, and remote IPv4/IPv6 addresses (keeping loopback and
/// version numbers intact).
pub fn redact_text(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut result = run_redactor(input, redact_bearer_at);
    result = run_redactor(&result, redact_secret_assignment_at);
    result = run_redactor(&result, redact_webhook_url_at);
    result = run_redactor(&result, redact_query_token_at);
    result = run_redactor(&result, redact_email_at);
    result = run_redactor(&result, redact_user_profile_at);
    result = run_redactor(&result, redact_computer_line_at);
    result = run_redactor(&result, redact_account_sid_at);
    result = redact_this_pc(&result);
    result = run_redactor(&result, redact_ipv4_at);
    result = run_redactor(&result, redact_ipv6_at);
    result
}

// ---------------------------------------------------------------------------------------------
// Redaction JSON and rules summary
// ---------------------------------------------------------------------------------------------

fn is_secret_key(key_lower: &str) -> bool {
    SECRET_EXACT_KEYS.contains(&key_lower)
        || SECRET_KEY_MARKERS
            .iter()
            .any(|marker| key_lower.contains(marker))
}

fn redact_node(node: &mut Node, include_apps: bool) {
    match node {
        Node::Object(fields) => {
            for (key, child) in fields.iter_mut() {
                if child.is_null() {
                    continue;
                }
                let key_lower = key.to_ascii_lowercase();
                if is_secret_key(&key_lower) {
                    *child = Node::String("[REDACTED]".into());
                    continue;
                }
                if key_lower == "note" {
                    *child = Node::String("[OMITTED]".into());
                    continue;
                }
                if !include_apps && APP_IDENTITY_KEYS.contains(&key_lower.as_str()) {
                    *child = Node::String("[OMITTED]".into());
                    continue;
                }
                if NETWORK_NAME_KEYS.contains(&key_lower.as_str()) {
                    if let Node::Array(items) = child {
                        for item in items.iter_mut() {
                            *item = Node::String("[REDACTED-NETWORK]".into());
                        }
                        continue;
                    }
                }
                if IP_OR_HOST_KEYS.contains(&key_lower.as_str()) {
                    if let Node::String(s) = child {
                        if !s.trim().is_empty() {
                            if !s.starts_with("127.0.0.1") {
                                *child = Node::String("[REDACTED-IP]".into());
                            }
                            continue;
                        }
                    }
                }
                if DOMAIN_KEYS.contains(&key_lower.as_str()) {
                    if let Node::String(s) = child {
                        if !s.trim().is_empty() {
                            *child = Node::String("[REDACTED-DOMAIN]".into());
                            continue;
                        }
                    }
                }
                if let Node::String(s) = child {
                    *s = redact_text(s);
                } else {
                    redact_node(child, include_apps);
                }
            }
        }
        Node::Array(items) => {
            for item in items.iter_mut() {
                match item {
                    Node::String(s) => *s = redact_text(s),
                    Node::Null => {}
                    other => redact_node(other, include_apps),
                }
            }
        }
        _ => {}
    }
}

/// Redacts a JSON document (comments and trailing commas allowed). Unparseable text is redacted
/// as plain text. `include_apps = false` also omits process names/paths, service names and rule
/// names.
pub fn redact_json(json: &str, include_apps: bool) -> String {
    if json.trim().is_empty() {
        return json.to_string();
    }
    let mut node = match jsonc::parse(json) {
        Ok(node) => node,
        Err(_) => return redact_text(json),
    };
    if matches!(node, Node::Null) {
        return json.to_string();
    }
    redact_node(&mut node, include_apps);
    node.to_pretty()
}

fn has_non_null_property(obj: &Node, name: &str) -> bool {
    matches!(obj.get(name), Some(v) if !v.is_null())
}

fn has_non_empty_string(obj: &Node, name: &str) -> bool {
    matches!(obj.get(name), Some(Node::String(s)) if !s.trim().is_empty())
}

fn has_non_empty_array(obj: &Node, name: &str) -> bool {
    matches!(obj.get(name), Some(Node::Array(items)) if !items.is_empty())
}

/// Counts rules by kind and features, like `DiagnoseBundle.SummarizeRules`.
pub fn summarize_rules(rules_json: &str) -> String {
    let mut total = 0u32;
    let mut enabled = 0u32;
    let mut limit = 0u32;
    let mut block = 0u32;
    let mut allow = 0u32;
    let mut with_schedule = 0u32;
    let mut with_quota = 0u32;
    let mut with_conn_filters = 0u32;
    let mut service_rules = 0u32;
    let mut with_network = 0u32;

    let parsed = jsonc::parse(rules_json);
    let Ok(root) = parsed else {
        return "{\n  \"error\": \"Could not parse rules JSON\"\n}".to_string();
    };
    let array: Option<&[Node]> = match &root {
        Node::Array(items) => Some(items),
        Node::Object(_) => match root.get("rules") {
            Some(Node::Array(items)) => Some(items),
            _ => None,
        },
        _ => None,
    };
    if let Some(items) = array {
        for rule in items {
            if rule.as_object().is_none() {
                continue;
            }
            total += 1;
            if rule.get("enabled") != Some(&Node::Bool(false)) {
                enabled += 1;
            }
            if let Some(action) = rule.get("action") {
                let action_text = match action {
                    Node::Number(n) => match n.parse::<i32>().ok() {
                        Some(0) => "Limit",
                        Some(1) => "Block",
                        Some(2) => "Allow",
                        _ => "",
                    },
                    Node::String(s) => s.as_str(),
                    _ => "",
                };
                if action_text.eq_ignore_ascii_case("Limit") {
                    limit += 1;
                } else if action_text.eq_ignore_ascii_case("Block") {
                    block += 1;
                } else if action_text.eq_ignore_ascii_case("Allow") {
                    allow += 1;
                }
            }
            if has_non_null_property(rule, "schedule") {
                with_schedule += 1;
            }
            if has_non_null_property(rule, "quota") {
                with_quota += 1;
            }
            if has_non_empty_string(rule, "serviceName") {
                service_rules += 1;
            }
            if rule.get("meteredOnly") == Some(&Node::Bool(true))
                || has_non_empty_array(rule, "networkNames")
            {
                with_network += 1;
            }
            if has_non_empty_string(rule, "remoteAddressFilter")
                || has_non_null_property(rule, "protocolFilter")
                || has_non_empty_string(rule, "dnsDomainFilter")
                || has_non_empty_array(rule, "countryFilter")
                || has_non_null_property(rule, "remotePortFilter")
            {
                with_conn_filters += 1;
            }
        }
    }

    let summary = Node::Object(vec![
        ("totalRules".into(), Node::Number(total.to_string())),
        ("enabledRules".into(), Node::Number(enabled.to_string())),
        ("limitRules".into(), Node::Number(limit.to_string())),
        ("blockRules".into(), Node::Number(block.to_string())),
        ("allowRules".into(), Node::Number(allow.to_string())),
        ("withSchedule".into(), Node::Number(with_schedule.to_string())),
        ("withQuota".into(), Node::Number(with_quota.to_string())),
        (
            "withConnectionFilters".into(),
            Node::Number(with_conn_filters.to_string()),
        ),
        (
            "serviceTargetedRules".into(),
            Node::Number(service_rules.to_string()),
        ),
        (
            "withNetworkCondition".into(),
            Node::Number(with_network.to_string()),
        ),
    ]);
    summary.to_pretty()
}

// ---------------------------------------------------------------------------------------------
// Driver files
// ---------------------------------------------------------------------------------------------

fn is_rooted(path: &str) -> bool {
    let bytes = path.as_bytes();
    if path.starts_with('\\') || path.starts_with('/') {
        return true;
    }
    bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic()
}

fn under_windows_folder(path: &str) -> String {
    let windows = windows_dir();
    const SYSTEM_ROOT: &str = r"\SystemRoot\";
    if starts_with_ci(path, 0, SYSTEM_ROOT) && path.is_char_boundary(SYSTEM_ROOT.len()) {
        let rest = &path[SYSTEM_ROOT.len()..];
        return format!(r"{windows}\{}", rest.trim_start_matches(['\\', '/']));
    }
    if !is_rooted(path) && !windows.is_empty() {
        let rest = path.trim_start_matches(['\\', '/']);
        return format!("{windows}\\{rest}");
    }
    path.to_string()
}

/// `ProgramPathRegex`: `^(.+?\.(?:exe|sys|dll))(?:\s|$)` (case-insensitive, non-greedy).
fn program_path(value: &str) -> Option<&str> {
    let bytes = value.as_bytes();
    // `.+?` needs at least one character before the dot, so the extension starts at byte >= 1.
    for end in 5..=bytes.len() {
        if !value.is_char_boundary(end) {
            continue;
        }
        let ext = &bytes[end - 4..end];
        if !(ext.eq_ignore_ascii_case(b".exe")
            || ext.eq_ignore_ascii_case(b".sys")
            || ext.eq_ignore_ascii_case(b".dll"))
        {
            continue;
        }
        let followed_ok = match char_at(value, end) {
            None => true,
            Some(c) => c.is_whitespace(),
        };
        if followed_ok {
            return Some(&value[..end]);
        }
    }
    None
}

/// The file a service runs, from what `sc qc` printed. `None` when there's no BINARY_PATH_NAME
/// line, as for a service that isn't installed.
pub fn binary_path(sc_qc_output: &str) -> Option<String> {
    for raw_line in sc_qc_output.split('\n') {
        let line = raw_line.trim();
        if !starts_with_ci(line, 0, "BINARY_PATH_NAME") {
            continue;
        }
        let colon = line.find(':')?;
        let mut value = line[colon + 1..].trim();
        if let Some(rest) = value.strip_prefix(r"\??\") {
            value = rest;
        }
        let path = if let Some(rest) = value.strip_prefix('"') {
            let end = rest.find('"')?;
            &rest[..end]
        } else {
            match program_path(value) {
                Some(p) => p,
                None => value,
            }
        };
        if path.is_empty() {
            return None;
        }
        return Some(under_windows_folder(path));
    }
    None
}

/// The WinDivert files that exist: the driver Windows has registered and the WinDivert.dll beside
/// it, and the pair OpenNetLimit's service ships with.
pub fn driver_files(driver_config: Option<&str>, service_config: Option<&str>) -> Vec<String> {
    let mut candidates: Vec<String> = Vec::new();
    if let Some(config) = driver_config {
        if let Some(driver) = binary_path(config) {
            candidates.push(driver.clone());
            if let Some(folder) = onl_dir(&driver) {
                if !folder.is_empty() {
                    candidates.push(join_path(&folder, "WinDivert.dll"));
                }
            }
        }
    }
    if let Some(config) = service_config {
        if let Some(service) = binary_path(config) {
            if let Some(service_folder) = onl_dir(&service) {
                if !service_folder.is_empty() {
                    let folders = [
                        service_folder.clone(),
                        join_path(&join_path(&service_folder, "runtimes"), r"win-x64\native"),
                    ];
                    for folder in folders {
                        candidates.push(join_path(&folder, "WinDivert64.sys"));
                        candidates.push(join_path(&folder, "WinDivert.dll"));
                    }
                }
            }
        }
    }
    let mut seen: HashSet<String> = HashSet::new();
    let mut existing = Vec::new();
    for candidate in candidates {
        if !seen.insert(candidate.to_ascii_lowercase()) {
            continue;
        }
        if Path::new(&candidate).exists() {
            existing.push(candidate);
        }
    }
    existing
}

fn onl_dir(path: &str) -> Option<String> {
    onl_core::windows_folders::directory_name(path)
}

fn join_path(folder: &str, rest: &str) -> String {
    if folder.ends_with('\\') || folder.ends_with('/') {
        format!("{folder}{}", rest.trim_start_matches(['\\', '/']))
    } else {
        format!("{folder}\\{}", rest.trim_start_matches(['\\', '/']))
    }
}

fn sha256_hex_upper(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02X}"));
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Sources
// ---------------------------------------------------------------------------------------------

/// Where the bundle reads what Windows knows. The real implementation runs `sc.exe`,
/// `wevtutil.exe`, PowerShell and reads the registry; tests substitute their own.
pub trait DiagnoseSources {
    fn windows_build(&self) -> Result<String, String>;
    fn memory_integrity(&self) -> Result<String, String>;
    fn antivirus(&self) -> Result<String, String>;
    fn service_events(&self) -> Result<String, String>;
    fn query_service(&self, name: &str) -> Result<String, String>;
    fn query_service_config(&self, name: &str) -> Result<String, String>;
    fn last_self_test_file(&self) -> String {
        last_self_test_path()
    }
    /// What `sc query` prints for every service that's running.
    fn running_services(&self) -> Result<String, String> {
        Ok(String::new())
    }
    /// The accounts on this PC, so their names and profile folders can be taken out of the bundle.
    fn accounts(&self) -> Result<Vec<LocalAccount>, String> {
        Ok(Vec::new())
    }
    /// Entries from Windows' Code Integrity log about any WinDivert64.sys.
    fn driver_block_events(&self) -> Result<Vec<DriverBlockEvent>, String> {
        Ok(Vec::new())
    }
}

pub struct RealSources;

impl DiagnoseSources for RealSources {
    fn windows_build(&self) -> Result<String, String> {
        let key = RegKey::open_local_machine(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
            .ok_or_else(|| "Windows' CurrentVersion registry key is missing.".to_string())?;
        let (_major, _minor, version_build) = rtl_get_version().unwrap_or((10, 0, 0));
        let mut build = key
            .get_string("CurrentBuildNumber")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| version_build.to_string());
        if let Some(update) = key.get_dword("UBR") {
            build.push('.');
            build.push_str(&update.to_string());
        }
        let details: Vec<String> = [key.get_string("DisplayVersion"), key.get_string("EditionID")]
            .into_iter()
            .flatten()
            .filter(|d| !d.trim().is_empty())
            .collect();
        if details.is_empty() {
            Ok(build)
        } else {
            Ok(format!("{build} ({})", details.join(", ")))
        }
    }

    fn memory_integrity(&self) -> Result<String, String> {
        let subkey = r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity";
        let key = match RegKey::open_local_machine_checked(subkey) {
            Ok(Some(key)) => key,
            Ok(None) => return Ok("off (never turned on)".to_string()),
            Err(code) => {
                return Err(format!(
                    "Couldn't open the Memory Integrity registry key (error {code})."
                ))
            }
        };
        Ok(match key.get_dword("Enabled") {
            Some(1) => "on".to_string(),
            Some(0) => "off".to_string(),
            None => "off (never turned on)".to_string(),
            Some(other) => format!("set to {other}"),
        })
    }

    fn antivirus(&self) -> Result<String, String> {
        let program = join_path(
            &join_path(&join_path(&system_dir(), "WindowsPowerShell"), "v1.0"),
            "powershell.exe",
        );
        let names = run_program(
            &program,
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object { $_.displayName }",
            ],
            20,
            true,
        )?;
        let mut seen: HashSet<String> = HashSet::new();
        let mut products: Vec<String> = Vec::new();
        for line in names.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if seen.insert(line.to_ascii_lowercase()) {
                products.push(line.to_string());
            }
        }
        if products.is_empty() {
            Ok("none reported".to_string())
        } else {
            Ok(products.join(", "))
        }
    }

    fn service_events(&self) -> Result<String, String> {
        let program = join_path(&system_dir(), "wevtutil.exe");
        run_program(
            &program,
            &[
                "qe",
                "Application",
                "/q:*[System[Provider[@Name='OpenNetLimit']]]",
                "/c:50",
                "/rd:true",
                "/f:text",
            ],
            20,
            true,
        )
    }

    fn query_service(&self, name: &str) -> Result<String, String> {
        run_sc("query", name)
    }

    fn query_service_config(&self, name: &str) -> Result<String, String> {
        run_sc("qc", name)
    }

    fn running_services(&self) -> Result<String, String> {
        let program = join_path(&system_dir(), "sc.exe");
        run_program(&program, &["query"], 5, true)
    }

    fn accounts(&self) -> Result<Vec<LocalAccount>, String> {
        let mut accounts: Vec<LocalAccount> = Vec::new();
        let user = std::env::var("USERNAME").unwrap_or_default();
        let domain = std::env::var("USERDOMAIN").unwrap_or_default();
        if !user.trim().is_empty() {
            accounts.push(LocalAccount {
                name: Some(format!("{domain}\\{user}")),
                profile_folder: None,
            });
        }
        let machine = std::env::var("COMPUTERNAME").unwrap_or_default();
        // Local accounts from `net user`, so their names are hidden even when another account owns a file.
        if let Ok(output) = run_program(
            &join_path(&system_dir(), "net.exe"),
            &["user"],
            5,
            true,
        ) {
            for line in output.lines() {
                let name = line.trim();
                if name.is_empty()
                    || name.starts_with('-')
                    || name.to_ascii_lowercase().starts_with("user accounts")
                    || name.to_ascii_lowercase().starts_with("the command completed")
                {
                    continue;
                }
                for token in name.split_whitespace() {
                    accounts.push(LocalAccount {
                        name: Some(format!("{machine}\\{token}")),
                        profile_folder: None,
                    });
                }
            }
        }
        // Profile folders from Windows' ProfileList registry key (people, domain and work/school accounts).
        if let Some(list) = RegKey::open_local_machine(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList",
        ) {
            for sub in list.subkeys() {
                let upper = sub.to_ascii_uppercase();
                if !upper.starts_with("S-1-5-21-") && !upper.starts_with("S-1-12-1-") {
                    continue;
                }
                let Some(key) = list.open_subkey(&sub) else {
                    continue;
                };
                if let Some(path) = key.get_string("ProfileImagePath") {
                    let folder = onl_core::windows_folders::file_name(path.trim_end_matches(['\\', '/']));
                    if let Some(folder) = folder.filter(|f| !f.is_empty()) {
                        accounts.push(LocalAccount {
                            name: None,
                            profile_folder: Some(folder),
                        });
                    }
                }
            }
        }
        Ok(accounts)
    }

    fn driver_block_events(&self) -> Result<Vec<DriverBlockEvent>, String> {
        let program = join_path(&system_dir(), "wevtutil.exe");
        let xml = run_program(
            &program,
            &[
                "qe",
                "Microsoft-Windows-CodeIntegrity/Operational",
                "/q:*[System[(EventID=3033 or EventID=3076 or EventID=3077)]]",
                "/c:4000",
                "/rd:true",
                "/f:xml",
                "/e:Events",
            ],
            20,
            true,
        )?;
        let service_config = self.query_service_config(SERVICE_NAME).unwrap_or_default();
        let mut events = parse_driver_block_events(&xml);
        match_driver_events(&mut events, &driver_candidates(
            self.query_service_config(DRIVER_NAME).ok().as_deref(),
            Some(&service_config),
        ));
        Ok(events)
    }
}

fn driver_candidates(driver_config: Option<&str>, service_config: Option<&str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(cfg) = driver_config {
        if let Some(driver) = binary_path(cfg) {
            if let Some(folder) = onl_dir(&driver) {
                out.push(join_path(&folder, "WinDivert64.sys"));
            }
        }
    }
    if let Some(cfg) = service_config {
        if let Some(service) = binary_path(cfg) {
            if let Some(folder) = onl_dir(&service) {
                out.push(join_path(&folder, "WinDivert64.sys"));
                out.push(join_path(
                    &join_path(&join_path(&folder, "runtimes"), "win-x64"),
                    "native\\WinDivert64.sys",
                ));
            }
        }
    }
    out
}

fn device_tail(path: &str) -> String {
    // "\Device\HarddiskVolume3\Program Files\OpenNetLimit\WinDivert64.sys" -> "Program Files\..."
    let trimmed = path.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with(r"\device\") {
        let rest = &trimmed[8..];
        if let Some(idx) = rest.find('\\') {
            return rest[idx + 1..].to_ascii_lowercase();
        }
        return rest.to_ascii_lowercase();
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 3 && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/') {
        return trimmed[3..].replace('/', "\\").to_ascii_lowercase();
    }
    trimmed.replace('/', "\\").to_ascii_lowercase()
}

pub fn match_driver_events(events: &mut [DriverBlockEvent], driver_files: &[String]) {
    if events.is_empty() {
        return;
    }
    let ours: Vec<String> = driver_files.iter().map(|p| device_tail(p)).collect();
    for event in events.iter_mut() {
        event.ours = match &event.file_path {
            Some(file) if !file.trim().is_empty() && !ours.is_empty() => {
                let tail = device_tail(file);
                Some(ours.iter().any(|o| *o == tail))
            }
            _ => None,
        };
    }
}

/// Reads what `wevtutil qe /f:xml /e:Events` prints, keeping only events about a WinDivert driver.
pub fn parse_driver_block_events(xml: &str) -> Vec<DriverBlockEvent> {
    let mut events = Vec::new();
    for block in split_event_blocks(xml) {
        let event_id = extract_between(block, "<EventID>", "</EventID>")
            .and_then(|s| s.trim().parse::<i32>().ok());
        let time = extract_between(block, "SystemTime='", "'")
            .or_else(|| extract_between(block, "SystemTime=\"", "\""))
            .map(str::to_string);
        let (Some(event_id), Some(time)) = (event_id, time) else {
            continue;
        };
        let field = |name: &str| -> Option<String> {
            let needles = [
                format!("Name='{name}'>"),
                format!("Name=\"{name}\">"),
                format!("Name='{name}'/>"),
            ];
            for needle in needles {
                if let Some(start) = block.find(&needle) {
                    let rest = &block[start + needle.len()..];
                    if needle.ends_with("/>") {
                        return None;
                    }
                    let end = rest.find("</Data>")?;
                    return Some(rest[..end].trim().to_string());
                }
            }
            None
        };
        let file = field("File Name").or_else(|| field("FileNameBuffer"));
        let original = field("OriginalFileName");
        let is_driver = match &file {
            Some(f) if !f.is_empty() => onl_core::windows_folders::file_name(f)
                .map(|n| n.eq_ignore_ascii_case("WinDivert64.sys"))
                .unwrap_or(false),
            _ => original
                .as_deref()
                .map(|o| o.eq_ignore_ascii_case("WinDivert.sys"))
                .unwrap_or(false),
        };
        if !is_driver {
            continue;
        }
        let policy_name = field("PolicyName").filter(|s| !s.is_empty());
        let policy_id = field("PolicyGUID").filter(|s| !s.is_empty());
        events.push(DriverBlockEvent {
            time_utc: time,
            event_id,
            policy_name,
            policy_id,
            file_path: file.filter(|s| !s.is_empty()),
            ours: None,
        });
    }
    events
}

/// Splits what `wevtutil qe /e:Events` prints into one slice per `<Event ...>` entry (not
/// `<Events>`, `<EventID>`, `<EventData>` and the like).
fn split_event_blocks(xml: &str) -> Vec<&str> {
    let mut blocks = Vec::new();
    let mut search_from = 0usize;
    while let Some(rel) = xml[search_from..].find("<Event") {
        let start = search_from + rel;
        let after = xml[start + "<Event".len()..].chars().next();
        if matches!(after, Some('>') | Some(' ') | Some('\t') | Some('\r') | Some('\n')) {
            if let Some(end_rel) = xml[start..].find("</Event>") {
                blocks.push(&xml[start..start + end_rel]);
                search_from = start + end_rel + "</Event>".len();
                continue;
            }
            break;
        }
        search_from = start + "<Event".len();
    }
    blocks
}

fn extract_between<'a>(text: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let s = text.find(start)? + start.len();
    let e = text[s..].find(end)? + s;
    Some(&text[s..e])
}

fn run_sc(verb: &str, name: &str) -> Result<String, String> {
    let program = join_path(&system_dir(), "sc.exe");
    run_program(&program, &[verb, name], 5, false)
}

fn file_name_of(path: &str) -> String {
    onl_core::windows_folders::file_name(path).unwrap_or_else(|| path.to_string())
}

/// Runs one of Windows' own programs with no window and returns what it printed.
fn run_program(
    program: &str,
    arguments: &[&str],
    timeout_secs: u64,
    exit_code_fails: bool,
) -> Result<String, String> {
    use std::process::{Command, Stdio};
    #[cfg(windows)]
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let name = file_name_of(program);
    let mut command = Command::new(program);
    command
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    command.creation_flags(CREATE_NO_WINDOW);
    let mut child = command
        .spawn()
        .map_err(|_| format!("{name} didn't start."))?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let out_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(pipe) = stdout_pipe.as_mut() {
            let _ = std::io::Read::read_to_end(pipe, &mut buf);
        }
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(pipe) = stderr_pipe.as_mut() {
            let _ = std::io::Read::read_to_end(pipe, &mut buf);
        }
        buf
    });

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_reader.join();
                    let _ = err_reader.join();
                    return Err(format!("{name} didn't finish within {timeout_secs} seconds."));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_reader.join();
                let _ = err_reader.join();
                return Err(format!("{name} didn't start."));
            }
        }
    };

    let out_bytes = out_reader.join().unwrap_or_default();
    let err_bytes = err_reader.join().unwrap_or_default();
    let text = String::from_utf8_lossy(&out_bytes).trim().to_string();
    let error = String::from_utf8_lossy(&err_bytes).trim().to_string();
    let code = status.code().unwrap_or(-1);
    if exit_code_fails && code != 0 {
        let source = if !error.is_empty() { &error } else { &text };
        let reason = source.lines().next().unwrap_or("").trim();
        return Err(if !reason.is_empty() {
            reason.to_string()
        } else {
            format!("{name} stopped with exit code {code}.")
        });
    }
    Ok(if !text.is_empty() { text } else { error })
}

// ---- Registry + version helpers (raw advapi32 / ntdll FFI) ----

type Hkey = *mut std::ffi::c_void;
// Windows headers sign-extend the predefined HKEY values to ULONG_PTR on 64-bit.
const HKEY_LOCAL_MACHINE: Hkey = 0xFFFF_FFFF_8000_0002usize as Hkey;
const KEY_READ: u32 = 0x2001_9;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_DWORD: u32 = 4;

#[link(name = "advapi32")]
extern "system" {
    fn RegOpenKeyExW(
        h_key: Hkey,
        lp_sub_key: *const u16,
        ul_options: u32,
        sam_desired: u32,
        phk_result: *mut Hkey,
    ) -> i32;
    fn RegQueryValueExW(
        h_key: Hkey,
        lp_value_name: *const u16,
        lp_reserved: *mut u32,
        lp_type: *mut u32,
        lp_data: *mut u8,
        lpcb_data: *mut u32,
    ) -> i32;
    fn RegCloseKey(h_key: Hkey) -> i32;
    fn RegEnumKeyExW(
        h_key: Hkey,
        dw_index: u32,
        lp_name: *mut u16,
        lpcch_name: *mut u32,
        lp_reserved: *mut u32,
        lp_class: *mut u16,
        lpcch_class: *mut u32,
        lpft_last_write_time: *mut u64,
    ) -> i32;
}

#[link(name = "ntdll")]
extern "system" {
    fn RtlGetVersion(version_info: *mut OsVersionInfoW) -> i32;
}

#[repr(C)]
struct OsVersionInfoW {
    os_version_info_size: u32,
    major_version: u32,
    minor_version: u32,
    build_number: u32,
    platform_id: u32,
    csd_version: [u16; 128],
}

fn rtl_get_version() -> Option<(u32, u32, u32)> {
    let mut info: OsVersionInfoW = unsafe { std::mem::zeroed() };
    info.os_version_info_size = std::mem::size_of::<OsVersionInfoW>() as u32;
    let status = unsafe { RtlGetVersion(&mut info) };
    if status == 0 {
        Some((info.major_version, info.minor_version, info.build_number))
    } else {
        None
    }
}

struct RegKey(Hkey);

impl Drop for RegKey {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

impl RegKey {
    /// Opens a key under HKLM; `None` when it doesn't exist or can't be opened.
    fn open_local_machine(subkey: &str) -> Option<Self> {
        match Self::open_local_machine_checked(subkey) {
            Ok(key) => key,
            Err(_) => None,
        }
    }

    fn open_local_machine_checked(subkey: &str) -> Result<Option<Self>, u32> {
        let sub = wide(subkey);
        let mut handle: Hkey = std::ptr::null_mut();
        let status = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.as_ptr(), 0, KEY_READ, &mut handle) };
        if status == 0 {
            Ok(Some(RegKey(handle)))
        } else if status == 2 {
            Ok(None)
        } else {
            Err(status as u32)
        }
    }

    fn subkeys(&self) -> Vec<String> {
        let mut names = Vec::new();
        let mut index = 0u32;
        loop {
            let mut buffer = [0u16; 256];
            let mut len = buffer.len() as u32;
            let status = unsafe {
                RegEnumKeyExW(
                    self.0,
                    index,
                    buffer.as_mut_ptr(),
                    &mut len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if status != 0 {
                break;
            }
            names.push(String::from_utf16_lossy(&buffer[..len as usize]));
            index += 1;
        }
        names
    }

    fn open_subkey(&self, name: &str) -> Option<Self> {
        let sub = wide(name);
        let mut handle: Hkey = std::ptr::null_mut();
        let status = unsafe { RegOpenKeyExW(self.0, sub.as_ptr(), 0, KEY_READ, &mut handle) };
        if status == 0 {
            Some(RegKey(handle))
        } else {
            None
        }
    }

    fn query(&self, name: &str) -> Option<(u32, Vec<u8>)> {
        let value = wide(name);
        let mut kind: u32 = 0;
        let mut size: u32 = 0;
        let status = unsafe {
            RegQueryValueExW(
                self.0,
                value.as_ptr(),
                std::ptr::null_mut(),
                &mut kind,
                std::ptr::null_mut(),
                &mut size,
            )
        };
        if status != 0 {
            return None;
        }
        let mut data = vec![0u8; size as usize];
        let status = unsafe {
            RegQueryValueExW(
                self.0,
                value.as_ptr(),
                std::ptr::null_mut(),
                &mut kind,
                data.as_mut_ptr(),
                &mut size,
            )
        };
        if status != 0 {
            return None;
        }
        data.truncate(size as usize);
        Some((kind, data))
    }

    fn get_string(&self, name: &str) -> Option<String> {
        let (kind, data) = self.query(name)?;
        if kind != REG_SZ && kind != REG_EXPAND_SZ {
            return None;
        }
        let units: Vec<u16> = data
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
        Some(String::from_utf16_lossy(&units[..end]))
    }

    fn get_dword(&self, name: &str) -> Option<u32> {
        let (kind, data) = self.query(name)?;
        if kind != REG_DWORD || data.len() < 4 {
            return None;
        }
        Some(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
    }
}

fn os_description() -> String {
    let product = RegKey::open_local_machine(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
        .and_then(|k| k.get_string("ProductName"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Windows".to_string());
    let product = if starts_with_ci(&product, 0, "microsoft") {
        product
    } else {
        format!("Microsoft {product}")
    };
    let (major, minor, build) = rtl_get_version().unwrap_or((10, 0, 0));
    format!("{product} {major}.{minor}.{build}")
}

fn os_architecture() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        "X64"
    }
    #[cfg(target_arch = "aarch64")]
    {
        "Arm64"
    }
    #[cfg(target_arch = "x86")]
    {
        "X86"
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86")))]
    {
        "Unknown"
    }
}

// ---------------------------------------------------------------------------------------------
// Bundle
// ---------------------------------------------------------------------------------------------

fn io_message(err: &std::io::Error) -> String {
    err.to_string()
}

fn show(part: Result<String, String>, failure: &str, warnings: &mut Vec<String>) -> String {
    match part {
        Err(err) => {
            warnings.push(format!("{failure}: {}", redact_text(&err)));
            UNREADABLE.to_string()
        }
        Ok(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                "(nothing reported)".to_string()
            } else {
                trimmed.to_string()
            }
        }
    }
}

fn capped(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        let mut out: String = text.chars().take(max_chars).collect();
        out.push_str("\n(cut off here)");
        out
    }
}

fn read_text_file(path: &Path) -> std::io::Result<String> {
    let bytes = std::fs::read(path)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Builds the diagnostics bundle at `output_path`, replacing any file already there.
pub fn create_bundle(
    output_path: &str,
    include_apps: bool,
    data_dir: &str,
    fetch_endpoint: &dyn Fn(&str) -> Result<Option<String>, String>,
    sources: &dyn DiagnoseSources,
) -> Result<DiagnoseResult, String> {
    let full_output = absolute_path(output_path);
    if let Some(parent) = Path::new(&full_output).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| io_message(&e))?;
        }
    }
    // Create/truncate up front, like the C# FileMode.Create stream: an unwritable path fails now.
    let mut out_file = std::fs::File::create(&full_output).map_err(|e| io_message(&e))?;

    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    let mut entry_names: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut cautions: Vec<String> = Vec::new();
    let accounts = match sources.accounts() {
        Ok(list) => list,
        Err(err) => {
            warnings.push(format!(
                "Could not read the names of the accounts on this PC, so look for them in the files before you share this: {}",
                redact_text(&err)
            ));
            Vec::new()
        }
    };
    let write_entry = |entries: &mut Vec<(String, Vec<u8>)>,
                           entry_names: &mut Vec<String>,
                           name: &str,
                           content: &str| {
        entries.push((name.to_string(), content.as_bytes().to_vec()));
        entry_names.push(name.to_string());
    };

    let build = sources.windows_build();
    let memory_integrity = sources.memory_integrity();
    let antivirus = sources.antivirus();
    let events = sources.service_events();
    let service_state = sources.query_service(SERVICE_NAME);
    let service_config = sources.query_service_config(SERVICE_NAME);
    let driver_state = sources.query_service(DRIVER_NAME);
    let driver_config = sources.query_service_config(DRIVER_NAME);

    let service_config_text = service_config.as_ref().ok().cloned();
    let driver_config_text = driver_config.as_ref().ok().cloned();
    let running_services = sources.running_services();
    let shaper_cautions: Vec<String> = match &running_services {
        Ok(text) => traffic_shapers_in(text)
            .into_iter()
            .map(|(_, caution)| caution)
            .collect(),
        Err(_) => Vec::new(),
    };
    let shaper_names: Vec<String> = match &running_services {
        Ok(text) => traffic_shapers_in(text)
            .into_iter()
            .map(|(name, _)| name)
            .collect(),
        Err(_) => Vec::new(),
    };
    cautions.extend(shaper_cautions);
    let driver_events = sources.driver_block_events();

    let mut env = String::new();
    env.push_str(&format!("OpenNetLimit-RS version: {VERSION}\n"));
    env.push_str("Made by: onl\n");
    env.push_str(&format!("Generated UTC: {}\n", o_format(Utc::now())));
    env.push_str(&format!("OS: {} ({})\n", os_description(), os_architecture()));
    env.push_str(&format!(
        "Windows build: {}\n",
        show(build, "Could not read the Windows build", &mut warnings)
    ));
    env.push_str(&format!(
        "Memory Integrity: {}\n",
        show(memory_integrity, "Could not read the Memory Integrity setting", &mut warnings)
    ));
    env.push_str(&format!(
        "Antivirus: {}\n",
        show(antivirus, "Could not read the antivirus products", &mut warnings)
    ));
    match &running_services {
        Err(err) => {
            warnings.push(format!(
                "Could not read which services are running: {}",
                redact_text(err)
            ));
            env.push_str(&format!("Other traffic shapers: {UNREADABLE}\n"));
        }
        Ok(text) => {
            let names = if shaper_names.is_empty() {
                "none running".to_string()
            } else {
                shaper_names.join(", ")
            };
            let _ = text;
            env.push_str(&format!("Other traffic shapers: {names}\n"));
        }
    }
    env.push_str(&format!(
        "Framework: Rust (onl {})\n",
        env!("CARGO_PKG_VERSION")
    ));
    let api_url_set = std::env::var("OPENNETLIMIT_API_URL")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    let api_key_set = std::env::var("OPENNETLIMIT_API_KEY")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    env.push_str(&format!("OPENNETLIMIT_API_URL set: {api_url_set}\n"));
    env.push_str(&format!("OPENNETLIMIT_API_KEY set: {api_key_set}\n"));
    let no_update = std::env::var("OPENNETLIMIT_NO_UPDATE_CHECK").unwrap_or_else(|_| "(unset)".to_string());
    env.push_str(&format!("OPENNETLIMIT_NO_UPDATE_CHECK: {no_update}\n"));
    env.push_str(&format!("IncludeApps: {include_apps}\n"));
    env.push('\n');
    env.push_str(&format!("--- Service: {SERVICE_NAME} ---\n"));
    env.push_str(&redact_text(&show(
        service_state,
        &format!("Could not run sc query {SERVICE_NAME}"),
        &mut warnings,
    )));
    env.push('\n');
    env.push_str(&redact_text(&show(
        service_config,
        &format!("Could not run sc qc {SERVICE_NAME}"),
        &mut warnings,
    )));
    env.push('\n');
    env.push_str(&format!("--- Driver: {DRIVER_NAME} ---\n"));
    env.push_str(&redact_text(&show(
        driver_state,
        &format!("Could not run sc query {DRIVER_NAME}"),
        &mut warnings,
    )));
    env.push('\n');
    env.push_str(&redact_text(&show(
        driver_config,
        &format!("Could not run sc qc {DRIVER_NAME}"),
        &mut warnings,
    )));
    env.push('\n');
    env.push_str("--- Driver files ---\n");
    append_driver_files(
        &mut env,
        driver_files(driver_config_text.as_deref(), service_config_text.as_deref()),
        &mut warnings,
    );
    env.push_str("--- Windows Driver Policy ---\n");
    match &driver_events {
        Ok(events) => {
            let candidates = driver_candidates(
                driver_config_text.as_deref(),
                service_config_text.as_deref(),
            );
            let mut matched = events.clone();
            match_driver_events(&mut matched, &candidates);
            env.push_str(&format!(
                "WinDivert driver policy mode: {}\n",
                driver_policy_mode(&matched)
            ));
        }
        Err(err) => {
            env.push_str(&format!("WinDivert driver policy mode: {UNREADABLE}\n"));
            let _ = err;
        }
    }
    env.push_str("--- Last self test ---\n");
    let self_test = read_self_test(sources, &mut env, &mut warnings);
    write_entry(&mut entries, &mut entry_names, "environment.txt", &env);

    match events {
        Err(err) => warnings.push(format!(
            "Could not read the service's entries in the event log: {}",
            redact_text(&err)
        )),
        Ok(text) => {
            let content = if text.trim().is_empty() {
                "The Application event log has no entries from OpenNetLimit-RS.".to_string()
            } else {
                redact_text(&capped(&text, MAX_EVENTS_TEXT))
            };
            write_entry(&mut entries, &mut entry_names, "service-events.txt", &content);
        }
    }
    match &driver_events {
        Err(err) => warnings.push(format!(
            "Could not read the Code Integrity event log: {}",
            redact_text(err)
        )),
        Ok(events) => {
            let candidates = driver_candidates(
                driver_config_text.as_deref(),
                service_config_text.as_deref(),
            );
            let mut matched = events.clone();
            match_driver_events(&mut matched, &candidates);
            let content = redact_text(&capped(&describe_driver_blocks(&matched), MAX_EVENTS_TEXT));
            write_entry(&mut entries, &mut entry_names, "driver-block-events.txt", &content);
        }
    }
    if let Some(text) = &self_test {
        write_entry(
            &mut entries,
            &mut entry_names,
            "last-selftest.txt",
            &redact_text(&capped(text, MAX_SELF_TEST_TEXT)),
        );
    }

    let data = Path::new(data_dir);

    if let Some(status) = safe_fetch("/api/v1/status", fetch_endpoint, &mut warnings) {
        entries.push((
            "service-status.json".to_string(),
            redact_json(&status, true).into_bytes(),
        ));
        entry_names.push("service-status.json".to_string());
        if let Some(caution) = readable_virustotal_caution(&status) {
            cautions.push(caution);
        }
    }
    collect_endpoint(
        "pc-limit.json",
        "/api/v1/pc-limit",
        true,
        fetch_endpoint,
        &mut entries,
        &mut entry_names,
        &mut warnings,
    );

    let mut rules_json = safe_fetch("/api/v1/rules", fetch_endpoint, &mut warnings);
    if rules_json.is_none() {
        let local_rules = data.join("rules.json");
        if local_rules.exists() {
            match read_text_file(&local_rules) {
                Ok(text) => rules_json = Some(text),
                Err(err) => warnings.push(format!(
                    "Could not read rules.json: {}",
                    redact_text(&io_message(&err))
                )),
            }
        }
    }
    if let Some(rules) = &rules_json {
        write_entry(
            &mut entries,
            &mut entry_names,
            "rules-summary.json",
            &summarize_rules(rules),
        );
        if include_apps {
            write_entry(
                &mut entries,
                &mut entry_names,
                "rules.json",
                &redact_json(rules, true),
            );
        }
    }

    if include_apps {
        collect_endpoint(
            "snapshot.json",
            "/api/v1/snapshot",
            true,
            fetch_endpoint,
            &mut entries,
            &mut entry_names,
            &mut warnings,
        );
        collect_endpoint(
            "quotas.json",
            "/api/v1/quotas",
            true,
            fetch_endpoint,
            &mut entries,
            &mut entry_names,
            &mut warnings,
        );
    }

    // The service's data folder: last-error.txt and its state files, redacted.
    collect_text_file(
        &data.join("last-error.txt"),
        "last-error.txt",
        &mut entries,
        &mut entry_names,
        &mut warnings,
    );
    for file in DATA_FILES {
        collect_json_file(
            &data.join(file),
            &format!("data/{file}"),
            include_apps,
            &mut entries,
            &mut entry_names,
            &mut warnings,
        );
    }
    if include_apps {
        collect_json_file(
            &data.join("rules.json"),
            "data/rules.json",
            true,
            &mut entries,
            &mut entry_names,
            &mut warnings,
        );
    }
    if data.join("paused").exists() {
        write_entry(
            &mut entries,
            &mut entry_names,
            "data/paused.txt",
            "stay-paused marker is present",
        );
    }

    // Manifest, written last so it lists every collected entry.
    let redacted = Node::Array(
        [
            "API keys & tokens",
            "Webhook addresses",
            "Remote IP addresses and domains",
            "Windows user profile names",
            "Email addresses",
            "Tokens in web addresses",
            "The PC's name, and account names and SIDs, in event log entries",
        ]
        .into_iter()
        .map(|s| Node::String(s.to_string()))
        .collect(),
    );
    let manifest = Node::Object(vec![
        ("version".into(), Node::String(VERSION.to_string())),
        (
            "generatedAtUtc".into(),
            Node::String(o_format(Utc::now())),
        ),
        ("includeApps".into(), Node::Bool(include_apps)),
        ("redacted".into(), redacted),
        (
            "entries".into(),
            Node::Array(entry_names.iter().cloned().map(Node::String).collect()),
        ),
        (
            "cautions".into(),
            Node::Array(cautions.iter().cloned().map(Node::String).collect()),
        ),
        (
            "warnings".into(),
            Node::Array(warnings.iter().cloned().map(Node::String).collect()),
        ),
    ]);
    write_entry(
        &mut entries,
        &mut entry_names,
        "manifest.json",
        &manifest.to_pretty(),
    );

    if !accounts.is_empty() {
        for (_, data) in entries.iter_mut() {
            let text = String::from_utf8_lossy(data).into_owned();
            *data = redact_accounts(&text, &accounts).into_bytes();
        }
    }

    zip::write_zip(&mut out_file, &entries).map_err(|e| io_message(&e))?;
    out_file.flush().map_err(|e| io_message(&e))?;

    Ok(DiagnoseResult {
        output_path: full_output,
        entries: entry_names,
        warnings,
        cautions,
    })
}

/// What to say when the service's status says its environment holds a VirusTotal key, or None.
pub fn readable_virustotal_caution(status_json: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(status_json).ok()?;
    if value.get("virusTotalKeyInEnvironment").and_then(|v| v.as_bool()) != Some(true) {
        return None;
    }
    let saved = value
        .get("virusTotalKeySaved")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let variable = "OPENNETLIMIT_VIRUSTOTAL_API_KEY";
    Some(format!(
        "every account on this PC can read the VirusTotal key in {variable}. {}",
        if saved {
            "The service uses the saved key and ignores this one, so remove the variable."
        } else {
            "Save the key with `onl virustotal-key set` in an Administrator terminal, then remove the variable and restart the service."
        }
    ))
}

#[allow(clippy::too_many_arguments)]
fn collect_endpoint(
    entry_name: &str,
    endpoint: &str,
    include_apps: bool,
    fetch_endpoint: &dyn Fn(&str) -> Result<Option<String>, String>,
    entries: &mut Vec<(String, Vec<u8>)>,
    entry_names: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    if let Some(body) = safe_fetch(endpoint, fetch_endpoint, warnings) {
        let content = redact_json(&body, include_apps);
        entries.push((entry_name.to_string(), content.into_bytes()));
        entry_names.push(entry_name.to_string());
    }
}

fn safe_fetch(
    endpoint: &str,
    fetch_endpoint: &dyn Fn(&str) -> Result<Option<String>, String>,
    warnings: &mut Vec<String>,
) -> Option<String> {
    match fetch_endpoint(endpoint) {
        Ok(body) => body,
        Err(err) => {
            warnings.push(format!("Could not fetch {endpoint}: {}", redact_text(&err)));
            None
        }
    }
}

fn collect_text_file(
    file_path: &Path,
    entry_name: &str,
    entries: &mut Vec<(String, Vec<u8>)>,
    entry_names: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    if !file_path.exists() {
        return;
    }
    match read_text_file(file_path) {
        Ok(text) => {
            entries.push((entry_name.to_string(), redact_text(&text).into_bytes()));
            entry_names.push(entry_name.to_string());
        }
        Err(err) => warnings.push(format!(
            "Could not read {entry_name}: {}",
            redact_text(&io_message(&err))
        )),
    }
}

fn collect_json_file(
    file_path: &Path,
    entry_name: &str,
    include_apps: bool,
    entries: &mut Vec<(String, Vec<u8>)>,
    entry_names: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    if !file_path.exists() {
        return;
    }
    match read_text_file(file_path) {
        Ok(text) => {
            entries.push((
                entry_name.to_string(),
                redact_json(&text, include_apps).into_bytes(),
            ));
            entry_names.push(entry_name.to_string());
        }
        Err(err) => warnings.push(format!(
            "Could not read {entry_name}: {}",
            redact_text(&io_message(&err))
        )),
    }
}

fn append_driver_files(env: &mut String, files: Vec<String>, warnings: &mut Vec<String>) {
    if files.is_empty() {
        env.push_str(UNREADABLE);
        env.push('\n');
        warnings.push(
            "Could not find the WinDivert driver files. Neither sc qc WinDivert nor sc qc OpenNetLimit led to them."
                .to_string(),
        );
        return;
    }
    for file in files {
        let name = file_name_of(&file);
        match std::fs::read(&file) {
            Ok(bytes) => {
                let hash = sha256_hex_upper(&bytes);
                env.push_str(&format!(
                    "{name}  {} bytes  SHA-256 {hash}  {}\n",
                    bytes.len(),
                    redact_text(&file)
                ));
            }
            Err(err) => {
                env.push_str(&format!("{name}  {UNREADABLE}\n"));
                warnings.push(format!(
                    "Could not read the driver file {name}: {}",
                    redact_text(&io_message(&err))
                ));
            }
        }
    }
}

fn read_self_test(
    sources: &dyn DiagnoseSources,
    env: &mut String,
    warnings: &mut Vec<String>,
) -> Option<String> {
    let path = sources.last_self_test_file();
    if path.is_empty() || !Path::new(&path).exists() {
        env.push_str("None yet. Run onl selftest to check that limits work on this PC.\n");
        return None;
    }
    match read_text_file(Path::new(&path)) {
        Ok(text) => {
            let modified = std::fs::metadata(&path)
                .and_then(|m| m.modified())
                .ok()
                .map(DateTime::<Utc>::from)
                .unwrap_or_else(Utc::now);
            env.push_str(&format!(
                "Saved {} UTC, in last-selftest.txt\n",
                o_format(modified)
            ));
            Some(text)
        }
        Err(err) => {
            env.push_str(UNREADABLE);
            env.push('\n');
            warnings.push(format!(
                "Could not read the last self test: {}",
                redact_text(&io_message(&err))
            ));
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn redact_text_redacts_api_keys_remote_ips_and_user_paths() {
        let input = "OS: Microsoft Windows 10.0.26100.2605\n\
X-OpenNetLimit-Key: super-secret-key-1234567890\n\
Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig\n\
Connected to 93.184.216.34:443 and 2001:db8::42 from 127.0.0.1 and ::1\n\
Path: C:\\Users\\Alice\\AppData\\Local\\OpenNetLimit\\rules.json";
        let redacted = redact_text(input);
        assert!(redacted.contains("10.0.26100.2605"), "{redacted}");
        assert!(redacted.contains("127.0.0.1"), "{redacted}");
        assert!(redacted.contains("::1"), "{redacted}");
        assert!(!redacted.contains("super-secret-key-1234567890"), "{redacted}");
        assert!(!redacted.contains("eyJhbGciOiJIUzI1NiJ9"), "{redacted}");
        assert!(!redacted.contains("93.184.216.34"), "{redacted}");
        assert!(!redacted.contains("2001:db8::42"), "{redacted}");
        assert!(!redacted.contains("Alice"), "{redacted}");
        assert!(redacted.contains(r"C:\Users\<user>\AppData"), "{redacted}");
        assert!(redacted.contains("[REDACTED]"), "{redacted}");
        assert!(redacted.contains("[REDACTED-IP]"), "{redacted}");
    }

    #[test]
    fn redact_text_redacts_json_keys_emails_url_tokens_and_forward_slash_paths() {
        let input = "Plugin failed: {\"webhookUrl\": \"https://hooks.example.com/services/T0/B0/abc\", \"apiKey\": \"k-777\"}\n\
Callback https://example.net/cb?user=1&access_token=tok456&sig=sig789 refused\n\
Reported by someone.else@example.org\n\
Log at C:/Users/Dana/AppData/Local/OpenNetLimit and C:\\\\Users\\\\Erin\\\\Desktop";
        let redacted = redact_text(input);
        assert!(!redacted.contains("hooks.example.com"), "{redacted}");
        assert!(!redacted.contains("k-777"), "{redacted}");
        assert!(!redacted.contains("tok456"), "{redacted}");
        assert!(!redacted.contains("sig789"), "{redacted}");
        assert!(!redacted.contains("someone.else@example.org"), "{redacted}");
        assert!(!redacted.contains("Dana"), "{redacted}");
        assert!(!redacted.contains("Erin"), "{redacted}");
        assert!(redacted.contains("user=1"), "{redacted}");
        assert!(redacted.contains("C:/Users/<user>/AppData"), "{redacted}");
        assert!(redacted.contains("[REDACTED-EMAIL]"), "{redacted}");
        // A bare webhook URL (not introduced by a secret key) keeps only its scheme.
        let bare = redact_text("fetch https://hooks.example.com/services/abc failed");
        assert!(bare.contains("https://[REDACTED-HOST]/[REDACTED]"), "{bare}");
    }

    #[test]
    fn redact_text_redacts_computer_lines_and_sids() {
        let input = "Event[0]:\n  Source: OpenNetLimit\n  Computer: DESKTOP-SECRET1\n  User: S-1-5-21-1111111111-2222222222-3333333333-1001\n  Description:\nREST call from 203.0.113.9 refused, apiKey=abc123\n";
        let redacted = redact_text(input);
        assert!(!redacted.contains("DESKTOP-SECRET1"), "{redacted}");
        assert!(redacted.contains("Computer: [REDACTED-PC]"), "{redacted}");
        assert!(!redacted.contains("S-1-5-21-1111111111"), "{redacted}");
        assert!(redacted.contains("S-1-5-21-[REDACTED]"), "{redacted}");
        assert!(!redacted.contains("203.0.113.9"), "{redacted}");
        assert!(!redacted.contains("abc123"), "{redacted}");
        assert!(redacted.contains("REST call from"), "{redacted}");
    }

    #[test]
    fn redact_text_keeps_machine_name_inside_words() {
        // Machine name of the test process is short/unset; use a fake one through the env var
        // would race other tests, so check the boundary logic via the redactor path directly.
        let redacted = redact_text("host localhost 0.0.0.0 version 10.0.26100.2605");
        assert!(redacted.contains("localhost"), "{redacted}");
        assert!(redacted.contains("0.0.0.0"), "{redacted}");
        assert!(redacted.contains("10.0.26100.2605"), "{redacted}");
    }

    #[test]
    fn summarize_rules_counts_country_and_domain_filters_in_hand_edited_file() {
        let rules = "// edited by hand\n[\n  {\"processName\":\"a\",\"countryFilter\":[\"CN\"]},\n  {\"processName\":\"b\",\"dnsDomainFilter\":\"*.example.com\"},\n  {\"processName\":\"c\",\"countryFilter\":[]},\n  {\"processName\":\"d\",\"protocolFilter\":6},\n]";
        let summary = summarize_rules(rules);
        let parsed: serde_json::Value = serde_json::from_str(&summary).unwrap();
        assert_eq!(parsed["totalRules"], 4);
        assert_eq!(parsed["withConnectionFilters"], 3);
        assert_eq!(parsed["enabledRules"], 4);
    }

    #[test]
    fn summarize_rules_counts_every_kind() {
        let rules = r#"{"rules":[
            {"name":"a","enabled":false,"action":"Limit","schedule":{},"quota":{"dailyBytes":1},"serviceName":"BITS","meteredOnly":true,"remotePortFilter":443},
            {"name":"b","action":1,"networkNames":["Home"],"remoteAddressFilter":"1.2.3.4"},
            {"name":"c","action":2,"enabled":true,"protocolFilter":"Tcp","dnsDomainFilter":"x.test"}
        ]}"#;
        let parsed: serde_json::Value = serde_json::from_str(&summarize_rules(rules)).unwrap();
        assert_eq!(parsed["totalRules"], 3);
        assert_eq!(parsed["enabledRules"], 2);
        assert_eq!(parsed["limitRules"], 1);
        assert_eq!(parsed["blockRules"], 1);
        assert_eq!(parsed["allowRules"], 1);
        assert_eq!(parsed["withSchedule"], 1);
        assert_eq!(parsed["withQuota"], 1);
        assert_eq!(parsed["serviceTargetedRules"], 1);
        assert_eq!(parsed["withNetworkCondition"], 2);
        assert_eq!(parsed["withConnectionFilters"], 3);
    }

    #[test]
    fn summarize_rules_reports_parse_error() {
        assert_eq!(
            summarize_rules("not json"),
            "{\n  \"error\": \"Could not parse rules JSON\"\n}"
        );
    }

    #[test]
    fn redact_json_omits_apps_and_redacts_secrets() {
        let json = r#"{
            "processName": "secretapp",
            "processPath": "C:\\Users\\Bob\\secretapp.exe",
            "serviceName": null,
            "name": "My rule",
            "apiKey": "secret",
            "key": "exact-key",
            "keyboard": "kept",
            "remoteAddressFilter": "198.51.100.7/32",
            "localEndpoint": "127.0.0.1:5555",
            "dnsDomainFilter": "example.com",
            "networkNames": ["Home WiFi", "Work"],
            "nested": {"token": "abc", "text": "see 8.8.8.8"},
            "items": ["mail me at a@b.co", "plain"]
        }"#;
        let out = redact_json(json, false);
        assert!(out.contains("\"processName\": \"[OMITTED]\""), "{out}");
        assert!(out.contains("\"processPath\": \"[OMITTED]\""), "{out}");
        assert!(out.contains("\"name\": \"[OMITTED]\""), "{out}");
        assert!(out.contains("\"serviceName\": null"), "{out}");
        assert!(out.contains("\"apiKey\": \"[REDACTED]\""), "{out}");
        assert!(out.contains("\"key\": \"[REDACTED]\""), "{out}");
        assert!(out.contains("\"keyboard\": \"kept\""), "{out}");
        assert!(out.contains("\"remoteAddressFilter\": \"[REDACTED-IP]\""), "{out}");
        assert!(out.contains("\"localEndpoint\": \"127.0.0.1:5555\""), "{out}");
        assert!(out.contains("\"dnsDomainFilter\": \"[REDACTED-DOMAIN]\""), "{out}");
        assert!(out.contains("\"networkNames\": [\n    \"[REDACTED-NETWORK]\",\n    \"[REDACTED-NETWORK]\"\n  ]"), "{out}");
        assert!(out.contains("\"token\": \"[REDACTED]\""), "{out}");
        assert!(out.contains("see [REDACTED-IP]"), "{out}");
        assert!(out.contains("[REDACTED-EMAIL]"), "{out}");
        assert!(!out.contains("Home WiFi"), "{out}");
        assert!(!out.contains("8.8.8.8"), "{out}");

        let with_apps = redact_json(json, true);
        assert!(with_apps.contains("\"processName\": \"secretapp\""), "{with_apps}");
        assert!(with_apps.contains("\"name\": \"My rule\""), "{with_apps}");
        assert!(!with_apps.contains("Bob"), "{with_apps}");
        assert!(!with_apps.contains("Home WiFi"), "{with_apps}");
    }

    #[test]
    fn redact_json_handles_lenient_json_and_unparseable_text() {
        let json = "// hand edited\n[\n {\"processName\":\"a\",\"secretToken\":\"tok\",},\n]";
        let out = redact_json(json, false);
        assert!(!out.contains("tok"), "{out}");
        assert!(out.contains("\"processName\": \"[OMITTED]\""), "{out}");
        assert_eq!(redact_json("null", false), "null");
        assert_eq!(redact_json("   ", false), "   ");
        assert_eq!(redact_json("{broken apiKey=abc", false), "{broken apiKey=[REDACTED]");
    }

    #[test]
    fn binary_path_is_read_from_sc_qc() {
        let cases: [(&str, Option<&str>); 4] = [
            (
                r"        BINARY_PATH_NAME   : \??\C:\Program Files\OpenNetLimit\service\WinDivert64.sys",
                Some(r"C:\Program Files\OpenNetLimit\service\WinDivert64.sys"),
            ),
            (
                r#"        BINARY_PATH_NAME   : "C:\Program Files\OpenNetLimit\service\OpenNetLimit.Service.exe" --run"#,
                Some(r"C:\Program Files\OpenNetLimit\service\OpenNetLimit.Service.exe"),
            ),
            (
                r"        BINARY_PATH_NAME   : C:\Tools\OpenNetLimit\OpenNetLimit.Service.exe --run",
                Some(r"C:\Tools\OpenNetLimit\OpenNetLimit.Service.exe"),
            ),
            (
                "[SC] OpenService FAILED 1060:\n\nThe specified service does not exist as an installed service.",
                None,
            ),
        ];
        for (sc_qc, expected) in cases {
            let input = format!("SERVICE_NAME: x\n{sc_qc}\n        LOAD_ORDER_GROUP   :\n");
            assert_eq!(binary_path(&input).as_deref(), expected, "{sc_qc}");
        }
    }

    #[test]
    fn subsequence_not_matched_for_program_path() {
        assert_eq!(program_path("C:\\a\\svc.exe --run"), Some("C:\\a\\svc.exe"));
        assert_eq!(program_path("C:\\a\\svc.EXE\targ"), Some("C:\\a\\svc.EXE"));
        assert_eq!(program_path("C:\\\u{7528}\u{6237}\\svc.exe --run"), Some("C:\\\u{7528}\u{6237}\\svc.exe"));
        assert_eq!(program_path("something else"), None);
    }

    #[test]
    fn real_sources_read_the_registry_and_os_description() {
        let sources = RealSources;
        let build = sources.windows_build().expect("windows build reads from registry");
        assert!(!build.trim().is_empty(), "{build}");
        assert!(build.chars().next().is_some_and(|c| c.is_ascii_digit()), "{build}");
        let memory = sources.memory_integrity().expect("memory integrity reads from registry");
        assert!(
            matches!(memory.as_str(), "on" | "off" | "off (never turned on)")
                || memory.starts_with("set to "),
            "{memory}"
        );
        let os = os_description();
        assert!(os.starts_with("Microsoft Windows "), "{os}");
        assert!(os.contains("10.0."), "{os}");
        assert!(matches!(os_architecture(), "X64" | "X86" | "Arm64" | "Unknown"));
    }

    // ---- Bundle tests with fake sources ----

    struct FakeSources {
        build: Result<String, String>,
        memory: Result<String, String>,
        antivirus: Result<String, String>,
        events: Result<String, String>,
        service_state: Result<String, String>,
        service_config: Result<String, String>,
        driver_state: Result<String, String>,
        driver_config: Result<String, String>,
        last_self_test: String,
    }

    impl FakeSources {
        fn quiet(self_test: &str) -> Self {
            Self {
                build: Ok("26100.2605 (24H2, Professional)".into()),
                memory: Ok("on".into()),
                antivirus: Ok("Windows Defender, Contoso Antivirus".into()),
                events: Ok(String::new()),
                service_state: Ok("SERVICE_NAME: OpenNetLimit STATE: RUNNING".into()),
                service_config: Ok("SERVICE_NAME: OpenNetLimit".into()),
                driver_state: Ok("SERVICE_NAME: WinDivert STATE: RUNNING".into()),
                driver_config: Ok("SERVICE_NAME: WinDivert".into()),
                last_self_test: self_test.into(),
            }
        }
    }

    impl DiagnoseSources for FakeSources {
        fn windows_build(&self) -> Result<String, String> {
            self.build.clone()
        }
        fn memory_integrity(&self) -> Result<String, String> {
            self.memory.clone()
        }
        fn antivirus(&self) -> Result<String, String> {
            self.antivirus.clone()
        }
        fn service_events(&self) -> Result<String, String> {
            self.events.clone()
        }
        fn query_service(&self, _name: &str) -> Result<String, String> {
            self.service_state.clone()
        }
        fn query_service_config(&self, name: &str) -> Result<String, String> {
            if name == "WinDivert" {
                self.driver_config.clone()
            } else {
                self.service_config.clone()
            }
        }
        fn last_self_test_file(&self) -> String {
            self.last_self_test.clone()
        }
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!("onl-diag-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn read_entry<'a>(entries: &'a [(String, Vec<u8>)], name: &str) -> Option<&'a str> {
        entries
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, d)| std::str::from_utf8(d).unwrap())
    }

    #[test]
    fn bundle_replaces_existing_file_and_contains_manifest() {
        let tmp = TempDir::new("replace");
        let zip_path = tmp.path().join("existing.zip");
        std::fs::write(&zip_path, "not a zip").unwrap();
        let sources = FakeSources::quiet(&tmp.path().join("none.txt").to_string_lossy());
        let result = create_bundle(
            zip_path.to_str().unwrap(),
            false,
            tmp.path().join("no-data").to_str().unwrap(),
            &|_| Ok(None),
            &sources,
        )
        .unwrap();
        let bytes = std::fs::read(&zip_path).unwrap();
        let entries = zip::read_stored_zip(&bytes).unwrap();
        assert!(read_entry(&entries, "manifest.json").is_some());
        assert!(read_entry(&entries, "environment.txt").is_some());
        assert!(result.output_path.ends_with("existing.zip"));
        let manifest: serde_json::Value =
            serde_json::from_str(read_entry(&entries, "manifest.json").unwrap()).unwrap();
        assert_eq!(manifest["version"], VERSION);
        assert_eq!(manifest["includeApps"], false);
        assert_eq!(manifest["warnings"].as_array().unwrap().len(), 1); // driver files missing
    }

    #[test]
    fn bundle_default_mode_omits_apps_and_redacts_secrets_ips() {
        let tmp = TempDir::new("default");
        let data = tmp.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(
            data.join("last-error.txt"),
            "2026-12-01T00:00:00Z [engine] Failed connecting to 203.0.113.55 with apiKey=secret999 for bob@example.com in C:/Users/Bob/AppData\nPlugin said {\"webhookUrl\": \"https://hooks.example.com/secret/abc\", \"secretToken\": \"tok123\"}",
        )
        .unwrap();
        std::fs::write(
            data.join("alerts.json"),
            "// alert rules, with a trailing comma\n[{\"name\":\"secretapp spike\",\"processName\":\"secretapp\",\"processPath\":\"C:\\\\Users\\\\Bob\\\\secretapp.exe\",\"thresholdBytesPerSecond\":1000},]",
        )
        .unwrap();
        std::fs::write(
            data.join("quotas.json"),
            r#"{"version":1,"quotas":[{"ruleId":"7d3c1c55-1f0e-4a43-9a32-2f3f1b0f5a10","processName":"secretapp","usedBytes":5}]}"#,
        )
        .unwrap();
        std::fs::write(data.join("ask-mode.json"), r#"{"enabled":true}"#).unwrap();
        std::fs::write(
            data.join("pc-limit.json"),
            r#"{"downloadBytesPerSecond":1048576,"uploadBytesPerSecond":0}"#,
        )
        .unwrap();
        std::fs::write(
            data.join("rules.json"),
            r#"[{"processName":"secretapp","action":"Limit"}]"#,
        )
        .unwrap();

        let zip_path = tmp.path().join("diag-default.zip");
        let fetch = |ep: &str| -> Result<Option<String>, String> {
            Ok(match ep {
                "/api/v1/status" => Some(r#"{"running":true,"activeRules":2}"#.to_string()),
                "/api/v1/pc-limit" => Some(r#"{"downloadBytesPerSecond":1048576,"uploadBytesPerSecond":0,"includeLan":false}"#.to_string()),
                "/api/v1/rules" => Some(r#"[{"processName":"secretapp","processPath":"C:\\Users\\Bob\\secretapp.exe","action":"Limit","remoteAddressFilter":"198.51.100.7/32"}]"#.to_string()),
                "/api/v1/snapshot" => Some(r#"{"processes":[{"processName":"secretapp","processPath":"C:\\Users\\Bob\\secretapp.exe"}]}"#.to_string()),
                _ => None,
            })
        };
        let sources = FakeSources::quiet(&tmp.path().join("none.txt").to_string_lossy());
        let result = create_bundle(
            zip_path.to_str().unwrap(),
            false,
            data.to_str().unwrap(),
            &fetch,
            &sources,
        )
        .unwrap();
        let bytes = std::fs::read(&zip_path).unwrap();
        let entries = zip::read_stored_zip(&bytes).unwrap();
        let names: HashSet<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
        for expected in [
            "manifest.json",
            "environment.txt",
            "service-status.json",
            "rules-summary.json",
            "last-error.txt",
            "data/alerts.json",
            "data/quotas.json",
            "data/ask-mode.json",
            "data/pc-limit.json",
        ] {
            assert!(names.contains(expected), "missing {expected}: {names:?}");
        }
        for absent in ["rules.json", "data/rules.json", "snapshot.json", "quotas.json"] {
            assert!(!names.contains(absent), "unexpected {absent}");
        }
        for (name, data) in &entries {
            let text = String::from_utf8_lossy(data);
            for secret in [
                "secret999",
                "tok123",
                "hooks.example.com",
                "bob@example.com",
                "203.0.113.55",
                "198.51.100.7",
                "secretapp",
                "Bob",
            ] {
                assert!(!text.contains(secret), "{name} leaked {secret}: {text}");
            }
        }
        let summary: serde_json::Value =
            serde_json::from_str(read_entry(&entries, "rules-summary.json").unwrap()).unwrap();
        assert_eq!(summary["totalRules"], 1);
        assert_eq!(summary["withConnectionFilters"], 1);
        assert_eq!(result.entries.last().map(String::as_str), Some("manifest.json"));
    }

    #[test]
    fn bundle_with_include_apps_includes_rules_and_snapshot_redacted() {
        let tmp = TempDir::new("apps");
        let data = tmp.path().join("data2");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(
            data.join("rules.json"),
            r#"[{"processName":"firefox","processPath":"C:\\Users\\Carol\\Apps\\firefox.exe","action":"Limit"}]"#,
        )
        .unwrap();
        let zip_path = tmp.path().join("diag-apps.zip");
        let fetch = |ep: &str| -> Result<Option<String>, String> {
            Ok(match ep {
                "/api/v1/status" => Some(r#"{"running":true}"#.to_string()),
                "/api/v1/rules" => Some(r#"[{"processName":"firefox","processPath":"C:\\Users\\Carol\\Apps\\firefox.exe","action":"Limit","remoteAddressFilter":"8.8.8.8"}]"#.to_string()),
                "/api/v1/snapshot" => Some(r#"{"processes":[{"processName":"firefox","processPath":"C:\\Users\\Carol\\Apps\\firefox.exe"}]}"#.to_string()),
                "/api/v1/quotas" => Some("[]".to_string()),
                _ => None,
            })
        };
        let sources = FakeSources::quiet(&tmp.path().join("none.txt").to_string_lossy());
        create_bundle(
            zip_path.to_str().unwrap(),
            true,
            data.to_str().unwrap(),
            &fetch,
            &sources,
        )
        .unwrap();
        let entries = zip::read_stored_zip(&std::fs::read(&zip_path).unwrap()).unwrap();
        assert!(read_entry(&entries, "rules.json").is_some());
        assert!(read_entry(&entries, "snapshot.json").is_some());
        assert!(read_entry(&entries, "quotas.json").is_some());
        assert!(read_entry(&entries, "data/rules.json").is_some());
        let rules = read_entry(&entries, "rules.json").unwrap();
        assert!(rules.contains("firefox"), "{rules}");
        assert!(!rules.contains("Carol"), "{rules}");
        assert!(!rules.contains("8.8.8.8"), "{rules}");
        assert!(rules.contains("[REDACTED-IP]"), "{rules}");
    }

    #[test]
    fn bundle_adds_windows_security_driver_events_and_self_test_redacted() {
        let tmp = TempDir::new("windows");
        let service_folder = tmp.path().join("Program Files").join("OpenNetLimit").join("service");
        std::fs::create_dir_all(&service_folder).unwrap();
        let driver = service_folder.join("WinDivert64.sys");
        std::fs::write(&driver, [1u8, 2, 3, 4]).unwrap();
        let library = service_folder.join("WinDivert.dll");
        std::fs::write(&library, [5u8, 6, 7]).unwrap();
        let self_test = tmp.path().join("last-selftest.txt");
        std::fs::write(
            &self_test,
            "OpenNetLimit-RS self test: 256.0 KB/s upload limit on onl\n  limited 262.1 KB/s  ok\nPASS\nlog in C:\\Users\\Bob\\AppData",
        )
        .unwrap();
        let service_exe = service_folder.join("OpenNetLimit.Service.exe");
        let mut sources = FakeSources::quiet(self_test.to_str().unwrap());
        sources.driver_config = Ok(format!(
            "SERVICE_NAME: WinDivert\n        TYPE               : 1  KERNEL_DRIVER\n        BINARY_PATH_NAME   : \\??\\{}\n",
            driver.display()
        ));
        sources.service_config = Ok(format!(
            "SERVICE_NAME: OpenNetLimit\n        BINARY_PATH_NAME   : \"{}\"\n        SERVICE_START_NAME : LocalSystem\n",
            service_exe.display()
        ));
        sources.events = Ok("Event[0]:\n  Source: OpenNetLimit\n  Computer: DESKTOP-SECRET1\n  User: S-1-5-21-1111111111-2222222222-3333333333-1001\n  Description:\nREST call from 203.0.113.9 refused, apiKey=abc123\n".into());
        let zip_path = tmp.path().join("diag-windows.zip");
        let result = create_bundle(
            zip_path.to_str().unwrap(),
            false,
            tmp.path().join("no-data").to_str().unwrap(),
            &|_| Ok(None),
            &sources,
        )
        .unwrap();
        let entries = zip::read_stored_zip(&std::fs::read(&zip_path).unwrap()).unwrap();
        let environment = read_entry(&entries, "environment.txt").unwrap();
        assert!(environment.contains("Windows build: 26100.2605 (24H2, Professional)"), "{environment}");
        assert!(environment.contains("Memory Integrity: on"), "{environment}");
        assert!(environment.contains("Antivirus: Windows Defender, Contoso Antivirus"), "{environment}");
        assert!(environment.contains("KERNEL_DRIVER"), "{environment}");
        assert!(environment.contains("SERVICE_START_NAME : LocalSystem"), "{environment}");
        assert!(environment.contains(&sha256_hex_upper(&[1, 2, 3, 4])), "{environment}");
        assert!(environment.contains(&sha256_hex_upper(&[5, 6, 7])), "{environment}");
        assert!(environment.contains("WinDivert.dll"), "{environment}");
        let events = read_entry(&entries, "service-events.txt").unwrap();
        assert!(events.contains("REST call from"), "{events}");
        let last = read_entry(&entries, "last-selftest.txt").unwrap();
        assert!(last.contains("PASS"), "{last}");
        assert!(result.warnings.is_empty(), "{:?}", result.warnings);
        for (name, data) in &entries {
            let text = String::from_utf8_lossy(data);
            for secret in [
                "203.0.113.9",
                "abc123",
                "DESKTOP-SECRET1",
                "S-1-5-21-1111111111",
                "Bob",
            ] {
                assert!(!text.contains(secret), "{name} leaked {secret}: {text}");
            }
        }
    }

    #[test]
    fn bundle_part_that_cannot_be_read_is_a_warning_and_rest_is_written() {
        let tmp = TempDir::new("warnings");
        let self_test = tmp.path().join("last-selftest.txt");
        std::fs::write(&self_test, "PASS").unwrap();
        let mut sources = FakeSources::quiet(self_test.to_str().unwrap());
        sources.service_config = Err("sc.exe is missing".into());
        sources.driver_config = Err("sc.exe is missing".into());
        sources.service_state = Err("sc.exe is missing".into());
        sources.driver_state = Err("sc.exe is missing".into());
        sources.events = Err("Access is denied".into());
        sources.build = Err("Access is denied".into());
        sources.memory = Err("Access is denied".into());
        sources.antivirus = Err("Access is denied".into());
        let zip_path = tmp.path().join("diag-warnings.zip");
        let result = create_bundle(
            zip_path.to_str().unwrap(),
            false,
            tmp.path().join("no-data").to_str().unwrap(),
            &|_| Ok(None),
            &sources,
        )
        .unwrap();
        let entries = zip::read_stored_zip(&std::fs::read(&zip_path).unwrap()).unwrap();
        assert!(read_entry(&entries, "environment.txt").is_some());
        assert!(read_entry(&entries, "manifest.json").is_some());
        for part in [
            "event log",
            "sc qc WinDivert",
            "sc qc OpenNetLimit",
            "driver files",
            "Windows build",
            "Memory Integrity",
            "antivirus",
        ] {
            assert!(
                result.warnings.iter().any(|w| w.to_ascii_lowercase().contains(&part.to_ascii_lowercase())),
                "no warning containing {part}: {:?}",
                result.warnings
            );
        }
        let manifest: serde_json::Value =
            serde_json::from_str(read_entry(&entries, "manifest.json").unwrap()).unwrap();
        assert_eq!(
            manifest["warnings"].as_array().unwrap().len(),
            result.warnings.len()
        );
        assert_eq!(manifest["entries"].as_array().unwrap().len() + 1, result.entries.len());
    }

    #[test]
    fn bundle_fetch_failures_become_warnings_and_fall_back_to_local_rules() {
        let tmp = TempDir::new("fetchfail");
        let data = tmp.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(
            data.join("rules.json"),
            r#"[{"processName":"a","action":"Block"}]"#,
        )
        .unwrap();
        let zip_path = tmp.path().join("diag-fetch.zip");
        let calls = RefCell::new(Vec::new());
        let fetch = |ep: &str| -> Result<Option<String>, String> {
            calls.borrow_mut().push(ep.to_string());
            match ep {
                "/api/v1/rules" => Err("{\"error\":\"stats unavailable\"}".to_string()),
                "/api/v1/status" => Err("The OpenNetLimit-RS service didn't answer in time.".to_string()),
                _ => Ok(None),
            }
        };
        let sources = FakeSources::quiet(&tmp.path().join("none.txt").to_string_lossy());
        let result = create_bundle(
            zip_path.to_str().unwrap(),
            false,
            data.to_str().unwrap(),
            &fetch,
            &sources,
        )
        .unwrap();
        assert!(result.warnings.iter().any(|w| w.contains("stats unavailable")), "{:?}", result.warnings);
        assert!(result.warnings.iter().any(|w| w.contains("didn't answer in time")));
        let entries = zip::read_stored_zip(&std::fs::read(&zip_path).unwrap()).unwrap();
        let summary: serde_json::Value =
            serde_json::from_str(read_entry(&entries, "rules-summary.json").unwrap()).unwrap();
        assert_eq!(summary["blockRules"], 1);
        assert_eq!(
            *calls.borrow(),
            vec![
                "/api/v1/status".to_string(),
                "/api/v1/pc-limit".to_string(),
                "/api/v1/rules".to_string()
            ]
        );
    }

    #[test]
    fn bundle_without_self_test_says_so_without_a_warning() {
        let tmp = TempDir::new("noself");
        let zip_path = tmp.path().join("diag-noselftest.zip");
        let sources = FakeSources::quiet(&tmp.path().join("none.txt").to_string_lossy());
        let result = create_bundle(
            zip_path.to_str().unwrap(),
            false,
            tmp.path().join("no-data").to_str().unwrap(),
            &|_| Ok(None),
            &sources,
        )
        .unwrap();
        let entries = zip::read_stored_zip(&std::fs::read(&zip_path).unwrap()).unwrap();
        assert!(read_entry(&entries, "last-selftest.txt").is_none());
        assert!(read_entry(&entries, "environment.txt").unwrap().contains("onl selftest"));
        assert!(!result.warnings.iter().any(|w| w.to_ascii_lowercase().contains("self test")));
    }

    #[test]
    fn paused_marker_is_recorded() {
        let tmp = TempDir::new("paused");
        let data = tmp.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("paused"), "stay").unwrap();
        let zip_path = tmp.path().join("diag-paused.zip");
        let sources = FakeSources::quiet(&tmp.path().join("none.txt").to_string_lossy());
        create_bundle(
            zip_path.to_str().unwrap(),
            false,
            data.to_str().unwrap(),
            &|_| Ok(None),
            &sources,
        )
        .unwrap();
        let entries = zip::read_stored_zip(&std::fs::read(&zip_path).unwrap()).unwrap();
        assert_eq!(
            read_entry(&entries, "data/paused.txt"),
            Some("stay-paused marker is present")
        );
    }

    #[test]
    fn new_file_name_matches_pattern() {
        let name = new_file_name();
        assert!(name.starts_with("opennetlimit-diagnose-"), "{name}");
        assert!(name.ends_with(".zip"), "{name}");
        assert_eq!(name.len(), "opennetlimit-diagnose-".len() + 15 + 4);
    }

    #[test]
    fn absolute_path_resolves_relative_against_cwd() {
        let abs = absolute_path("some/../diag.zip");
        assert!(Path::new(&abs).is_absolute(), "{abs}");
        assert!(abs.ends_with("diag.zip"), "{abs}");
        assert!(!abs.contains(".."), "{abs}");
    }

    // ---- OpenNetLimit 1.3.1 diagnostics additions ----

    #[test]
    fn redact_accounts_hides_domain_names_and_profile_folders_everywhere() {
        let accounts = vec![
            LocalAccount {
                name: Some("OFFICE\\Dana".into()),
                profile_folder: None,
            },
            LocalAccount {
                name: None,
                profile_folder: Some("Dana.OFFICE".into()),
            },
            LocalAccount {
                name: Some("CONTOSO\\José".into()),
                profile_folder: Some("José".into()),
            },
        ];
        let input = r#"OFFICE\dana and CONTOSO\José signed in. Couldn't open D:\Profiles\Dana.OFFICE\game.cfg or \Device\HarddiskVolume3\Users\José\x.txt. JSON "OFFICE\\Dana"."#;
        let out = redact_accounts(input, &accounts);
        assert_eq!(
            out,
            r#"[REDACTED-ACCOUNT] and [REDACTED-ACCOUNT] signed in. Couldn't open D:\Profiles\<user>\game.cfg or \Device\HarddiskVolume3\Users\<user>\x.txt. JSON "[REDACTED-ACCOUNT]"."#
        );
        // A bare word is left alone; only a name that's a folder after a slash is taken out.
        assert_eq!(redact_accounts("Dana wrote it", &accounts), "Dana wrote it");
        assert_eq!(redact_accounts("[REDACTED-PC]\\Dana", &accounts), "[REDACTED-ACCOUNT]");
    }

    #[test]
    fn redact_accounts_matches_json_encoded_non_ascii_names() {
        let accounts = vec![LocalAccount {
            name: Some("CONTOSO\\José".into()),
            profile_folder: None,
        }];
        let input = r#"{"user":"CONTOSO\\Jos\u00E9"}"#;
        let out = redact_accounts(input, &accounts);
        assert_eq!(out, r#"{"user":"[REDACTED-ACCOUNT]"}"#);
    }

    #[test]
    fn work_or_school_account_sids_are_redacted_too() {
        let input = "User: S-1-12-1-4444444444-555555555-666666666-777777777\n";
        let out = redact_text(input);
        assert!(!out.contains("4444444444"), "{out}");
        assert!(out.contains("S-1-12-1-[REDACTED]"), "{out}");
        assert!(!out.contains("555555555"), "{out}");
    }

    #[test]
    fn redact_json_omits_rule_notes_even_with_apps() {
        let json = r#"[{"processName":"game","note":"my private note","action":"Limit"}]"#;
        for include_apps in [false, true] {
            let out = redact_json(json, include_apps);
            assert!(!out.contains("my private note"), "{out}");
            assert!(out.contains("[OMITTED]"), "{out}");
        }
    }

    #[test]
    fn lists_other_traffic_shapers_with_where_to_turn_them_off() {
        let running = "SERVICE_NAME: Dhcp\nSTATE : 4 RUNNING\nSERVICE_NAME: KNDBWM\nSTATE : 4 RUNNING\nSERVICE_NAME: LenovoVantageService\n";
        let shapers = traffic_shapers_in(running);
        let names: Vec<&str> = shapers.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["Killer networking", "Lenovo Vantage"]);
        assert!(shapers[0].1.starts_with("Killer networking is running on this PC."));
        assert!(shapers[0].1.contains("Killer Intelligence Center"));
        assert!(shapers[1].1.contains("Network Boost in Lenovo Vantage"));
        assert!(traffic_shapers_in("SERVICE_NAME: Dhcp").is_empty());
        // SmartByte's two service names and cFosSpeed.
        assert_eq!(traffic_shapers_in("x: SmartByte Network Service x64").len(), 1);
        assert_eq!(traffic_shapers_in("x: cFosSpeedS")[0].0, "cFosSpeed");
    }

    #[test]
    fn driver_block_events_parse_and_name_the_policy_mode() {
        let xml = r#"<Events>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>3077</EventID><TimeCreated SystemTime='2026-12-23T06:29:12.0000000Z'/></System><EventData><Data Name='File Name'>\Device\HarddiskVolume3\Apps\OpenNetLimit\WinDivert64.sys</Data><Data Name='PolicyName'>Windows Driver Policy</Data><Data Name='PolicyGUID'>{8f9cb695-5d48-48d6-a329-7202b44607e3}</Data></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>3077</EventID><TimeCreated SystemTime='2026-12-22T06:29:12.0000000Z'/></System><EventData><Data Name='File Name'>\Device\HarddiskVolume3\Other\WinDivert64.sys</Data><Data Name='PolicyName'>Windows Driver Policy</Data><Data Name='PolicyGUID'>{8f9cb695-5d48-48d6-a329-7202b44607e3}</Data></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>3004</EventID><TimeCreated SystemTime='2026-12-21T06:29:12.0000000Z'/></System><EventData><Data Name='FileNameBuffer'>\Device\HarddiskVolume3\Other\something.exe</Data></EventData></Event>
</Events>"#;
        let mut events = parse_driver_block_events(xml);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event_id, 3077);
        assert_eq!(events[0].policy_id.as_deref(), Some("{8f9cb695-5d48-48d6-a329-7202b44607e3}"));
        assert_eq!(driver_policy_mode(&events), "not active"); // not matched to our files yet
        match_driver_events(&mut events, &[r"C:\Apps\OpenNetLimit\WinDivert64.sys".to_string()]);
        assert_eq!(events[0].ours, Some(true));
        assert_eq!(events[1].ours, Some(false));
        assert_eq!(driver_policy_mode(&events), "blocking");
        let text = describe_driver_blocks(&events);
        let lines: Vec<&str> = text.trim_end().split('\n').collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("2026-12-23 06:29:12 UTC  event 3077  WinDivert64.sys blocked"), "{}", lines[0]);
        assert!(lines[0].contains("by: The Windows Driver Policy"), "{}", lines[0]);
        assert!(lines[0].ends_with("file: OpenNetLimit-RS's"), "{}", lines[0]);
        assert!(lines[1].ends_with("file: at another path"), "{}", lines[1]);

        // Audit mode: the Windows Driver Policy only records that it would block.
        let audit = DriverBlockEvent {
            time_utc: "2026-12-23T06:29:12Z".into(),
            event_id: 3076,
            policy_name: None,
            policy_id: Some("{8f9cb695-5d48-48d6-a329-7202b44607e3}".into()),
            file_path: None,
            ours: Some(true),
        };
        assert_eq!(driver_policy_mode(&[audit.clone()]), "audit");
        let other_policy = DriverBlockEvent {
            policy_id: Some("{d2bda982-ccf6-4344-ac5b-0b44427b6816}".into()),
            ..audit
        };
        assert_eq!(driver_policy_mode(&[other_policy]), "not active");
        assert!(describe_driver_blocks(&[]).contains("no events 3033, 3076 or 3077"));
    }

    #[test]
    fn readable_virustotal_key_status_becomes_a_caution() {
        assert!(readable_virustotal_caution(r#"{"running":true}"#).is_none());
        let unsaved = readable_virustotal_caution(
            r#"{"virusTotalKeyInEnvironment":true,"virusTotalKeySaved":false}"#,
        )
        .unwrap();
        assert!(unsaved.contains("Save the key with `onl virustotal-key set`"), "{unsaved}");
        let saved = readable_virustotal_caution(
            r#"{"virusTotalKeyInEnvironment":true,"virusTotalKeySaved":true}"#,
        )
        .unwrap();
        assert!(saved.contains("ignores this one, so remove the variable"), "{saved}");
    }

    #[test]
    fn bundle_includes_history_data_file() {
        let tmp = TempDir::new("history-data");
        let data = tmp.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("history.json"), r#"{"hourlyDays":30,"dailyDays":0}"#).unwrap();
        let zip_path = tmp.path().join("diag-history.zip");
        let sources = FakeSources::quiet(&tmp.path().join("none.txt").to_string_lossy());
        create_bundle(
            zip_path.to_str().unwrap(),
            false,
            data.to_str().unwrap(),
            &|_| Ok(None),
            &sources,
        )
        .unwrap();
        let entries = zip::read_stored_zip(&std::fs::read(&zip_path).unwrap()).unwrap();
        assert!(read_entry(&entries, "data/history.json").is_some());
        let manifest: serde_json::Value =
            serde_json::from_str(read_entry(&entries, "manifest.json").unwrap()).unwrap();
        assert_eq!(manifest["cautions"].as_array().unwrap().len(), 0);
    }
}
