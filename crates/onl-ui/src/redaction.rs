//! Redaction for the UI diagnostics bundle, ported from `DiagnoseBundle.cs` (and sharing the
//! scanner logic of `crates/onl-cli/src/diagnose.rs`): API keys, tokens, webhook addresses,
//! query-string secrets, emails, Windows profile names, the PC's name and account SIDs, and
//! remote IPv4/IPv6 addresses (keeping loopback and version numbers intact).

use serde_json::Value;

/// Someone's account on this PC: its `DOMAIN\name`, and/or the name of its profile folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalAccount {
    pub name: Option<String>,
    pub profile_folder: Option<String>,
}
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

const SECRET_KEY_MARKERS: [&str; 17] = [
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
    "virustotal",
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
const DOMAIN_KEYS: [&str; 4] = [
    "dnsdomainfilter",
    "domain",
    "resolveddomain",
    "remotedomain",
];
const APP_IDENTITY_KEYS: [&str; 10] = [
    "processname",
    "processpath",
    "servicename",
    "services",
    "appxpackage",
    "name",
    "rulename",
    "autopausedbyprocess",
    "publisherfilter",
    "programname",
];
const NETWORK_NAME_KEYS: [&str; 3] = ["networknames", "networkname", "meteredbyuser"];

pub fn is_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if SECRET_EXACT_KEYS.iter().any(|k| *k == lower) {
        return true;
    }
    SECRET_KEY_MARKERS.iter().any(|marker| lower.contains(marker))
}

fn has_key(list: &[&str], key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    list.iter().any(|k| *k == lower)
}

/// Text the service logged. Without `include_apps` program files named in messages are taken
/// out too; then all the usual text redaction runs.
pub fn redact_log(text: &str, include_apps: bool) -> String {
    if include_apps {
        return redact_text(text);
    }
    redact_text(&redact_program_files(text))
}

fn redact_program_files(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut token = String::new();
    let flush = |token: &mut String, out: &mut String| {
        if token.is_empty() {
            return;
        }
        let trimmed = token.trim_end_matches(['.', ',', ';', ')', ']', '"', '\'']);
        let suffix = &token[trimmed.len()..];
        let lower = trimmed.to_ascii_lowercase();
        let is_program = lower.ends_with(".exe") || lower.ends_with(".sys") || lower.ends_with(".dll");
        let own = lower.contains("opennetlimit") || lower.contains("windivert") || lower.contains("onl.exe");
        if is_program && !own {
            out.push_str("[REDACTED-APP]");
            out.push_str(suffix);
        } else {
            out.push_str(token);
        }
        token.clear();
    };
    for ch in text.chars() {
        if ch.is_whitespace() {
            flush(&mut token, &mut out);
            out.push(ch);
        } else {
            token.push(ch);
        }
    }
    flush(&mut token, &mut out);
    out
}

fn redact_node(node: &mut Value, include_apps: bool) {
    match node {
        Value::Object(map) => {
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                let Some(child) = map.get_mut(&key) else { continue };
                if is_secret_key(&key) {
                    // Boolean status indicators (such as apiKeyConfigured) carry no secret.
                    if child.is_boolean() {
                        continue;
                    }
                    *child = Value::String("[REDACTED]".into());
                    continue;
                }
                if key.eq_ignore_ascii_case("note") || (!include_apps && has_key(&APP_IDENTITY_KEYS, &key)) {
                    *child = Value::String("[OMITTED]".into());
                    continue;
                }
                if has_key(&NETWORK_NAME_KEYS, &key) {
                    match child {
                        Value::String(_) => *child = Value::String("[REDACTED-NETWORK]".into()),
                        Value::Array(items) => {
                            for item in items.iter_mut() {
                                *item = Value::String("[REDACTED-NETWORK]".into());
                            }
                        }
                        _ => {}
                    }
                    continue;
                }
                if has_key(&IP_OR_HOST_KEYS, &key) {
                    if let Some(text) = child.as_str() {
                        if !text.trim().is_empty() {
                            *child = Value::String(if text.starts_with("127.0.0.1") {
                                text.to_string()
                            } else {
                                "[REDACTED-IP]".into()
                            });
                        }
                    }
                    continue;
                }
                if has_key(&DOMAIN_KEYS, &key) {
                    if let Some(text) = child.as_str() {
                        if !text.trim().is_empty() {
                            *child = Value::String("[REDACTED-DOMAIN]".into());
                        }
                    }
                    continue;
                }
                match child {
                    Value::String(text) => *text = redact_log(text, include_apps),
                    _ => redact_node(child, include_apps),
                }
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                match item {
                    Value::String(text) => *text = redact_log(text, include_apps),
                    _ => redact_node(item, include_apps),
                }
            }
        }
        _ => {}
    }
}

/// Redacts JSON values recursively (secret keys, app identity when apps are left out, network
/// names, addresses, domains and free text) and pretty-prints the result. Anything that isn't
/// JSON is redacted as text.
pub fn redact_json(json: &str, include_apps: bool) -> String {
    if json.trim().is_empty() {
        return json.to_string();
    }
    match serde_json::from_str::<Value>(json) {
        Ok(mut value) => {
            redact_node(&mut value, include_apps);
            serde_json::to_string_pretty(&value).unwrap_or_else(|_| redact_log(json, include_apps))
        }
        Err(_) => redact_log(json, include_apps),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_api_keys_tokens_ips_and_user_paths_but_keeps_versions_and_loopback() {
        let input = r#"OS: Microsoft Windows 10.0.26100.2605
X-OpenNetLimit-Key: super-secret-key-1234567890
Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig
Connected to 93.184.216.34:443 and 2001:db8::42 from 127.0.0.1 and ::1
Path: C:\Users\Alice\AppData\Local\OpenNetLimit\rules.json"#;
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
    fn redacts_json_secrets_app_identity_network_names_and_remote_values() {
        let json = r#"{
            "running": true,
            "apiKey": "k-777",
            "virusTotalKey": "vt-secret",
            "apiKeyConfigured": true,
            "processName": "secretapp",
            "processPath": "C:\\Users\\Bob\\secretapp.exe",
            "remoteEndpoint": "203.0.113.42:443",
            "localEndpoint": "127.0.0.1:5000",
            "remoteDomain": "metrics.example.net",
            "networkNames": ["Home WiFi"],
            "note": "my private note",
            "log": "apiKey=secret999 for bob@example.com"
        }"#;
        let redacted = redact_json(json, false);
        for secret in ["k-777", "vt-secret", "secretapp", "Bob", "203.0.113.42", "metrics.example.net", "Home WiFi", "private note", "secret999", "bob@example.com"] {
            assert!(!redacted.contains(secret), "{secret} leaked in {redacted}");
        }
        assert!(redacted.contains("\"apiKeyConfigured\": true"), "{redacted}");
        assert!(redacted.contains("[OMITTED]"), "{redacted}");
        assert!(redacted.contains("[REDACTED-IP]"), "{redacted}");
        assert!(redacted.contains("127.0.0.1:5000"), "{redacted}");
        assert!(redacted.contains("[REDACTED-NETWORK]"), "{redacted}");
        assert!(redacted.contains("[REDACTED-DOMAIN]"), "{redacted}");
        assert!(redacted.contains("[REDACTED-EMAIL]"), "{redacted}");
    }

    #[test]
    fn redacts_emails_webhooks_and_query_tokens_in_text() {
        let input = r#"Plugin said {"webhookUrl": "https://hooks.example.com/services/T0/B0/abc", "apiKey": "k-777"}
Callback https://example.net/cb?user=1&access_token=tok456&sig=sig789 refused
Reported by someone.else@example.org
Log at C:/Users/Dana/AppData/Local/OpenNetLimit and C:\Users\Erin\Desktop"#;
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
    }

    #[test]
    fn non_json_falls_back_to_text_redaction() {
        let redacted = redact_json("not json apiKey=secret123 203.0.113.5", false);
        assert!(!redacted.contains("secret123"));
        assert!(!redacted.contains("203.0.113.5"));
    }
}
