//! Port of `LocalPipeTransport.cs`: REST first, the local named pipe when REST is down or turns
//! the request down for want of an API key.

use crate::jsonfmt::format_json;
use crate::pipe::{self, PipeError};
use onl_core::ipc::PIPE_NAME;
use std::collections::HashMap;
use std::time::Duration;

pub const DEFAULT_PIPE_NAME: &str = PIPE_NAME;

/// How long a reply may take before the service counts as not answering.
pub const DEFAULT_REPLY_TIMEOUT: Duration = Duration::from_secs(5);

/// Pausing unloads the driver and resuming loads it again, which can take a while.
pub const ENGINE_REPLY_TIMEOUT: Duration = Duration::from_secs(30);

/// How long connecting to the pipe may take (C# `ConnectAsync(2000)`).
pub const CONNECT_TIMEOUT_MS: u32 = 2000;

pub const ADMIN_HINT: &str =
    "This change needs administrator rights. Run onl from an Administrator terminal, or set OPENNETLIMIT_API_KEY to the service's API key.";

pub const KEY_HINT: &str =
    "The service wants its API key for this. Set OPENNETLIMIT_API_KEY to the service's API key.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Delete,
}

impl HttpMethod {
    pub fn as_str(&self) -> &'static str {
        match self {
            HttpMethod::Get => "GET",
            HttpMethod::Post => "POST",
            HttpMethod::Put => "PUT",
            HttpMethod::Delete => "DELETE",
        }
    }
}

/// A REST reply: status code and decoded body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpReply {
    pub status: u16,
    pub body: String,
}

impl HttpReply {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// A REST request that got no HTTP reply at all (`HttpRequestException`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpError {
    pub message: String,
    pub is_timeout: bool,
}

impl HttpError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            is_timeout: false,
        }
    }

    pub fn timeout() -> Self {
        Self {
            message: String::new(),
            is_timeout: true,
        }
    }
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Something that can send one REST request. The real implementation is `winhttp::WinHttpClient`;
/// tests substitute a stub.
pub trait HttpSender {
    fn send(
        &self,
        method: HttpMethod,
        url: &str,
        api_key: Option<&str>,
        body: Option<&str>,
        timeout: Duration,
    ) -> Result<HttpReply, HttpError>;
}

/// What a request sent over REST, or over the local pipe when REST turned it down, came back with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackReply {
    pub succeeded: bool,
    pub body: String,
    /// What the user can do about a refusal, for stderr. `None` when there's nothing to add.
    pub hint: Option<String>,
}

pub fn can_fallback_to_local_pipe(base_url: &str, api_key: Option<&str>) -> bool {
    if !cfg!(windows) {
        return false;
    }
    if api_key.map(|k| !k.trim().is_empty()).unwrap_or(false) {
        return false;
    }
    let Some((scheme, rest)) = split_scheme(base_url) else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let Some(host) = host_of(rest) else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        return v4.is_loopback();
    }
    if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        return v6.is_loopback();
    }
    false
}

/// Splits `scheme://rest`; returns `None` when the URL isn't absolute.
pub(crate) fn split_scheme(url: &str) -> Option<(&str, &str)> {
    let idx = url.find("://")?;
    let scheme = &url[..idx];
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    Some((scheme, &url[idx + 3..]))
}

/// Host part of the authority after `scheme://` (without port, brackets kept for IPv6).
pub(crate) fn host_of(rest: &str) -> Option<&str> {
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if authority.is_empty() {
        return None;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let end = after_open.find(']')?;
        Some(&authority[..end + 2])
    } else {
        Some(authority.split(':').next().unwrap_or(authority))
    }
}

/// The REST API turned the request down for want of a key: 401 when the service has one and
/// none (or a wrong one) was sent, 403 when the service has none configured at all.
pub fn is_key_refusal(status: Option<u16>) -> bool {
    matches!(status, Some(401) | Some(403))
}

/// The pipe turned the command down because the caller isn't an administrator.
pub fn is_admin_refusal(reply: &str) -> bool {
    error_of(reply)
        .map(|e| e.to_ascii_lowercase().starts_with("unauthorized"))
        .unwrap_or(false)
}

/// The error a reply carries (`{"error": "..."}`), or `None` when it isn't one.
pub fn error_of(reply: &str) -> Option<String> {
    if reply.trim().is_empty() {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(reply).ok()?;
    match value {
        serde_json::Value::Object(map) => match map.get("error") {
            Some(serde_json::Value::String(s)) => Some(s.clone()),
            _ => None,
        },
        _ => None,
    }
}

pub fn is_error_reply(reply: &str) -> bool {
    error_of(reply).is_some()
}

pub fn reply_timeout_for(command: &str) -> Duration {
    let verb = command.split(' ').next().unwrap_or("");
    if verb.eq_ignore_ascii_case("PAUSE")
        || verb.eq_ignore_ascii_case("RESUME")
        || verb.eq_ignore_ascii_case("SET_AUTO_PAUSE")
        || verb.eq_ignore_ascii_case("RESTORE")
    {
        ENGINE_REPLY_TIMEOUT
    } else {
        DEFAULT_REPLY_TIMEOUT
    }
}

/// Sends one command over the local pipe and reads its one-line reply.
pub fn send_command(
    command: &str,
    pipe_name: &str,
    connect_timeout_ms: u32,
    reply_timeout: Option<Duration>,
) -> Result<(bool, String), PipeError> {
    let timeout = reply_timeout.unwrap_or_else(|| reply_timeout_for(command));
    let line = pipe::send_line(command, pipe_name, connect_timeout_ms, timeout)?;
    Ok((!is_error_reply(&line), line))
}

/// The sender `onl` uses for the real service pipe.
pub fn send_pipe_default(
    command: &str,
    reply_timeout: Option<Duration>,
) -> Result<(bool, String), PipeError> {
    send_command(command, DEFAULT_PIPE_NAME, CONNECT_TIMEOUT_MS, reply_timeout)
}

/// The signature of a pipe sender: command, optional reply timeout override.
pub type PipeSender<'a> = dyn Fn(&str, Option<Duration>) -> Result<(bool, String), PipeError> + 'a;

/// Sends the request to the REST API. When that's down, or turns the request down for want of
/// an API key, and `pipe_allowed` (the service is this PC's and no key is set), the same request
/// goes over the local pipe instead. Returns `Err` when neither answers.
#[allow(clippy::too_many_arguments)]
pub fn send_async(
    http: &dyn HttpSender,
    base_url: &str,
    api_key: Option<&str>,
    pipe_allowed: bool,
    method: HttpMethod,
    path: &str,
    json_body: Option<&str>,
    send_pipe: &PipeSender<'_>,
    http_timeout: Duration,
) -> Result<FallbackReply, HttpError> {
    let mut refusal: Option<u16> = None;
    let mut rest_body: Option<String> = None;
    let mut http_error: Option<HttpError> = None;

    let url = format!("{base_url}{path}");
    match http.send(method, &url, api_key, json_body, http_timeout) {
        Ok(response) => {
            let success = response.is_success();
            let status = response.status;
            rest_body = Some(response.body);
            if success || !is_key_refusal(Some(status)) {
                return Ok(FallbackReply {
                    succeeded: success,
                    body: rest_body.unwrap_or_default(),
                    hint: None,
                });
            }
            refusal = Some(status);
        }
        Err(err) => {
            http_error = Some(if err.is_timeout {
                HttpError::new("The OpenNetLimit-RS service didn't answer in time.")
            } else {
                err
            });
        }
    }

    let command = if pipe_allowed {
        try_map_to_pipe_command(method, path, json_body)
    } else {
        None
    };
    let piped = command.is_some();
    if let Some(command) = command {
        if let Ok((ok, body)) = send_pipe(&command, None) {
            let hint = if !ok && is_admin_refusal(&body) {
                Some(ADMIN_HINT.to_string())
            } else {
                None
            };
            return Ok(FallbackReply {
                succeeded: ok,
                body,
                hint,
            });
        }
        // The pipe isn't there either: say what REST said below.
    }

    if let Some(body) = rest_body {
        let hint = match refusal {
            None => None,
            Some(_) => Some(if piped { ADMIN_HINT } else { KEY_HINT }.to_string()),
        };
        return Ok(FallbackReply {
            succeeded: false,
            body,
            hint,
        });
    }
    Err(http_error.unwrap_or_else(|| HttpError::new("An error occurred while sending the request.")))
}

fn has_line_break(value: &str) -> bool {
    value.contains('\r') || value.contains('\n')
}

/// Maps a REST API request to an equivalent single-line named-pipe command, or returns `None`
/// when the endpoint/options have no direct pipe equivalent (CSV export, `rules import --replace`,
/// stats over a span the pipe can't ask for) or a value would break the line protocol.
pub fn try_map_to_pipe_command(
    method: HttpMethod,
    path_and_query: &str,
    json_body: Option<&str>,
) -> Option<String> {
    let (path, query_text) = match path_and_query.find('?') {
        Some(idx) => (&path_and_query[..idx], &path_and_query[idx + 1..]),
        None => (path_and_query, ""),
    };
    let query = parse_query(query_text);

    if has_line_break(&unescape_data_string(path))
        || query
            .iter()
            .any(|(k, v)| has_line_break(k) || has_line_break(v))
    {
        return None;
    }

    if query
        .get("format")
        .map(|f| f.eq_ignore_ascii_case("csv"))
        .unwrap_or(false)
    {
        return None;
    }

    match method {
        HttpMethod::Get => {
            if eq_path(path, "/api/v1/status") || eq_path(path, "/health") {
                return Some("STATUS".into());
            }
            if eq_path(path, "/api/v1/snapshot") {
                return Some("SNAPSHOT".into());
            }
            if eq_path(path, "/api/v1/processes") {
                return Some("PROCESSES".into());
            }
            if eq_path(path, "/api/v1/rules") {
                return Some("RULES".into());
            }
            if eq_path(path, "/api/v1/rules/explain") {
                return match query.get("process") {
                    Some(program) if !program.trim().is_empty() => {
                        Some(format!("EXPLAIN_RULES {program}"))
                    }
                    _ => None,
                };
            }
            if eq_path(path, "/api/v1/auto-pause") {
                return Some("AUTO_PAUSE".into());
            }
            if eq_path(path, "/api/v1/metered-networks") {
                return Some("METERED_NETWORKS".into());
            }
            if eq_path(path, "/api/v1/backup") {
                return Some("BACKUP".into());
            }
            if eq_path(path, "/api/v1/profiles") {
                return Some("PROFILES".into());
            }
            if eq_path(path, "/api/v1/pc-limit/suggestion") {
                return Some("PC_LIMIT_SUGGESTION".into());
            }
            if eq_path(path, "/api/v1/history") {
                return Some("HISTORY".into());
            }
            if eq_path(path, "/api/v1/quality") {
                return Some("QUALITY".into());
            }
            if eq_path(path, "/api/v1/quality/latency") {
                let hours = query.get("hours").and_then(|v| v.parse::<i32>().ok());
                return Some(match hours {
                    Some(hours) => format!("LATENCY_HISTORY {}", serde_json::json!({ "hours": hours })),
                    None => "LATENCY_HISTORY".into(),
                });
            }
            if eq_path(path, "/api/v1/quotas") {
                return Some("QUOTAS".into());
            }
            if eq_path(path, "/api/v1/alerts/new-apps") {
                return Some("NEW_APP_ALERTS".into());
            }
            if eq_path(path, "/api/v1/ip-names") {
                return Some("IP_NAMES".into());
            }
            if eq_path(path, "/api/v1/alerts/events") {
                return Some("ALERT_EVENTS".into());
            }
            if eq_path(path, "/api/v1/groups") {
                return Some("GROUPS".into());
            }
            if let Some(rest) = strip_prefix_ignore_case(path, "/api/v1/groups/") {
                let group = unescape_data_string(rest);
                return Some(if group.trim().is_empty() {
                    "GROUPS".into()
                } else {
                    format!("GROUP_RULES {group}")
                });
            }
            if eq_path(path, "/api/v1/connections") {
                return Some("CONNECTION_LOG".into());
            }
            if eq_path(path, "/api/v1/connections/history") {
                let mut body = serde_json::Map::new();
                if let Some(days) = query.get("days").and_then(|v| v.parse::<i32>().ok()) {
                    body.insert("days".into(), serde_json::Value::from(days));
                }
                if let Some(limit) = query.get("limit").and_then(|v| v.parse::<usize>().ok()) {
                    body.insert("limit".into(), serde_json::Value::from(limit));
                }
                if let Some(process) = query.get("process").or_else(|| query.get("processname")) {
                    body.insert("process".into(), serde_json::Value::from(process.clone()));
                }
                if let Some(host) = query.get("host") {
                    body.insert("host".into(), serde_json::Value::from(host.clone()));
                }
                if let Some(action) = query.get("action") {
                    body.insert("action".into(), serde_json::Value::from(action.clone()));
                }
                return Some(format!("CONNECTION_HISTORY {}", serde_json::Value::Object(body)));
            }
            if eq_path(path, "/api/v1/url-log") {
                let mut body = serde_json::Map::new();
                if let Some(days) = query.get("days").and_then(|v| v.parse::<i32>().ok()) {
                    body.insert("days".into(), serde_json::Value::from(days));
                }
                if let Some(limit) = query.get("limit").and_then(|v| v.parse::<usize>().ok()) {
                    body.insert("limit".into(), serde_json::Value::from(limit));
                }
                for key in ["direction", "process", "search"] {
                    if let Some(value) = query.get(key).filter(|v| !v.trim().is_empty()) {
                        body.insert(key.into(), serde_json::Value::from(value.clone()));
                    }
                }
                return if body.is_empty() {
                    Some("URL_LOG".into())
                } else {
                    Some(format!("URL_LOG {}", serde_json::Value::Object(body)))
                };
            }
            if eq_path(path, "/api/v1/hosts") {
                let mut body = serde_json::Map::new();
                if let Some(days) = query.get("days").and_then(|v| v.parse::<i32>().ok()) {
                    body.insert("days".into(), serde_json::Value::from(days));
                }
                if let Some(limit) = query.get("limit").and_then(|v| v.parse::<usize>().ok()) {
                    body.insert("limit".into(), serde_json::Value::from(limit));
                }
                return Some(format!("HOSTS {}", serde_json::Value::Object(body)));
            }
            if eq_path(path, "/api/v1/ports") {
                return Some(
                    match query.get("port") {
                        Some(port) if !port.trim().is_empty() => format!("PORTS {}", port.trim()),
                        _ => "PORTS".into(),
                    },
                );
            }
            if eq_path(path, "/api/v1/connections/open") {
                return Some(
                    match query.get("pid") {
                        Some(pid) if !pid.trim().is_empty() => format!("CONNECTIONS {pid}"),
                        _ => "CONNECTIONS".into(),
                    },
                );
            }
            if eq_path(path, "/api/v1/ask") {
                return Some("ASK".into());
            }
            if eq_path(path, "/api/v1/pc-limit") {
                return Some("PC_LIMIT".into());
            }
            if eq_path(path, "/api/v1/stats/top") {
                return if is_default(&query, "days", "7") && is_default(&query, "limit", "20") {
                    Some("STATS_TOP".into())
                } else {
                    None
                };
            }
            if eq_path(path, "/api/v1/stats/hourly") {
                if !is_default(&query, "hours", "24") {
                    return None;
                }
                return Some(
                    match query.get("processname") {
                        Some(proc) if !proc.trim().is_empty() => format!("STATS_HOURLY {proc}"),
                        _ => "STATS_HOURLY".into(),
                    },
                );
            }
            if eq_path(path, "/api/v1/stats/daily") {
                if !is_default(&query, "days", "30") {
                    return None;
                }
                return Some(
                    match query.get("processname") {
                        Some(proc) if !proc.trim().is_empty() => format!("STATS_DAILY {proc}"),
                        _ => "STATS_DAILY".into(),
                    },
                );
            }
            None
        }
        HttpMethod::Post => {
            if eq_path(path, "/api/v1/rules") {
                return Some(format!("ADD_RULE {}", compact_json(json_body)));
            }
            if eq_path(path, "/api/v1/profiles") {
                return Some(format!("ADD_PROFILE {}", compact_json(json_body)));
            }
            if eq_path(path, "/api/v1/restore") {
                let preview = query
                    .get("preview")
                    .map(|p| p.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                return Some(format!(
                    "{} {}",
                    if preview { "PREVIEW_RESTORE" } else { "RESTORE" },
                    compact_json(json_body)
                ));
            }
            if eq_path(path, "/api/v1/connections/close") {
                return Some(format!("CLOSE_CONNECTION {}", compact_json(json_body)));
            }
            if eq_path(path, "/api/v1/rules/import") {
                if query
                    .get("replace")
                    .map(|r| r.eq_ignore_ascii_case("true"))
                    .unwrap_or(false)
                {
                    return None;
                }
                return Some(format!("IMPORT_RULES {}", compact_json(json_body)));
            }
            if eq_path(path, "/api/v1/ask/answer") {
                return Some(format!("ASK_ANSWER {}", compact_json(json_body)));
            }
            if eq_path(path, "/api/v1/speedtest") {
                return Some("RUN_SPEED_TEST".into());
            }
            if eq_path(path, "/api/v1/engine/pause") {
                let stay = query
                    .get("stay")
                    .map(|s| s.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                let for_seconds = query.get("forSeconds").and_then(|s| s.trim().parse::<u64>().ok());
                let payload = match for_seconds {
                    Some(seconds) => format!(
                        "{{\"stayPaused\":{},\"forSeconds\":{seconds}}}",
                        if stay { "true" } else { "false" }
                    ),
                    None => format!("{{\"stayPaused\":{}}}", if stay { "true" } else { "false" }),
                };
                return Some(format!("PAUSE {payload}"));
            }
            if eq_path(path, "/api/v1/engine/resume") {
                return Some("RESUME".into());
            }
            None
        }
        HttpMethod::Put => {
            if eq_path(path, "/api/v1/ask") {
                return Some(format!("SET_ASK_MODE {}", compact_json(json_body)));
            }
            if eq_path(path, "/api/v1/auto-pause") {
                return Some(format!("SET_AUTO_PAUSE {}", compact_json(json_body)));
            }
            if eq_path(path, "/api/v1/metered-networks") {
                return Some(format!("SET_METERED_NETWORKS {}", compact_json(json_body)));
            }
            if eq_path(path, "/api/v1/profiles/active") {
                return Some(format!("USE_PROFILE {}", compact_json(json_body)));
            }
            if let Some(name) = profile_sub_path(path, "/triggers") {
                let mut triggers: serde_json::Map<String, serde_json::Value> =
                    serde_json::from_str(json_body.unwrap_or("{}")).ok()?;
                triggers.insert("name".into(), serde_json::Value::String(name));
                return Some(format!(
                    "SET_PROFILE_TRIGGERS {}",
                    serde_json::Value::Object(triggers)
                ));
            }
            if let Some(name) = profile_sub_path(path, "/pc-limit") {
                return Some(format!(
                    "SET_PROFILE_PC_LIMIT {{\"name\":{},\"limit\":{}}}",
                    serde_json::to_string(&name).ok()?,
                    compact_json(json_body)
                ));
            }
            if eq_path(path, "/api/v1/pc-limit") {
                return Some(format!("SET_PC_LIMIT {}", compact_json(json_body)));
            }
            if eq_path(path, "/api/v1/history") {
                return Some(format!("SET_HISTORY {}", compact_json(json_body)));
            }
            if eq_path(path, "/api/v1/quality") {
                return Some(format!("SET_QUALITY {}", compact_json(json_body)));
            }
            if eq_path(path, "/api/v1/alerts/new-apps") {
                return Some(format!("SET_NEW_APP_ALERTS {}", compact_json(json_body)));
            }
            if eq_path(path, "/api/v1/ip-names") {
                return Some(format!("SET_IP_NAME {}", compact_json(json_body)));
            }
            if eq_path(path, "/api/v1/url-log") {
                return Some(format!("SET_URL_LOGGING {}", compact_json(json_body)));
            }
            None
        }
        HttpMethod::Delete => {
            if let Some(rest) = strip_prefix_ignore_case(path, "/api/v1/rules/") {
                let id = unescape_data_string(rest);
                return if id.trim().is_empty() {
                    None
                } else {
                    Some(format!("REMOVE_RULE {id}"))
                };
            }
            if let Some(name) = profile_sub_path(path, "/pc-limit") {
                return Some(format!(
                    "SET_PROFILE_PC_LIMIT {{\"name\":{},\"limit\":null}}",
                    serde_json::to_string(&name).ok()?
                ));
            }
            if let Some(rest) = strip_prefix_ignore_case(path, "/api/v1/profiles/") {
                let name = unescape_data_string(rest);
                return if name.trim().is_empty() {
                    None
                } else {
                    Some(format!(
                        "DELETE_PROFILE {{\"name\":{}}}",
                        serde_json::to_string(&name).ok()?
                    ))
                };
            }
            if eq_path(path, "/api/v1/pc-limit") {
                return Some(
                    "CHANGE_PC_LIMIT {\"downloadBytesPerSecond\":0,\"uploadBytesPerSecond\":0}".into(),
                );
            }
            if eq_path(path, "/api/v1/url-log") {
                return Some("CLEAR_URL_LOG".into());
            }
            None
        }
    }
}

fn profile_sub_path(path: &str, suffix: &str) -> Option<String> {
    let rest = strip_prefix_ignore_case(path, "/api/v1/profiles/")?;
    if rest.len() <= suffix.len() || !rest[rest.len() - suffix.len()..].eq_ignore_ascii_case(suffix) {
        return None;
    }
    let raw = &rest[..rest.len() - suffix.len()];
    if raw.is_empty() || raw.contains('/') {
        return None;
    }
    Some(unescape_data_string(raw))
}

fn eq_path(path: &str, expected: &str) -> bool {
    path.eq_ignore_ascii_case(expected)
}

fn strip_prefix_ignore_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    if text.len() >= prefix.len() && text.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes()) {
        Some(&text[prefix.len()..])
    } else {
        None
    }
}

fn is_default(query: &HashMap<String, String>, name: &str, pipe_default: &str) -> bool {
    match query.get(name) {
        None => true,
        Some(value) => value.trim().is_empty() || value.trim() == pipe_default,
    }
}

/// Parses a query string into lower-cased keys (the C# dictionary is case-insensitive).
fn parse_query(query: &str) -> HashMap<String, String> {
    let mut result = HashMap::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        match pair.find('=') {
            Some(eq) => {
                result.insert(
                    unescape_data_string(&pair[..eq]).to_ascii_lowercase(),
                    unescape_data_string(&pair[eq + 1..]),
                );
            }
            None => {
                result.insert(unescape_data_string(pair).to_ascii_lowercase(), String::new());
            }
        }
    }
    result
}

/// `Uri.EscapeDataString`: unreserved RFC 3986 characters stay, everything else is UTF-8
/// percent-encoded with upper-case hex.
pub fn escape_data_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for &b in value.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

/// `Uri.UnescapeDataString`: percent-decodes UTF-8 sequences; anything that doesn't decode to
/// valid UTF-8 leaves the original text as it was.
pub fn unescape_data_string(value: &str) -> String {
    if !value.contains('%') {
        return value.to_string();
    }
    let bytes = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut had_invalid = false;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'%' {
            had_invalid = true;
        }
        out.push(bytes[i]);
        i += 1;
    }
    match String::from_utf8(out) {
        Ok(text) if !had_invalid || !text.contains('\u{FFFD}') => {
            if had_invalid {
                // A stray '%' is kept literally by Uri.UnescapeDataString; valid UTF-8 above
                // still decodes, so return the decoded text.
                text
            } else {
                text
            }
        }
        _ => value.to_string(),
    }
}

/// Compacts JSON to one line for the line-delimited pipe protocol. Unparseable text has its line
/// breaks replaced with spaces, matching `LocalPipeTransport.CompactJson`.
pub fn compact_json(json: Option<&str>) -> String {
    let Some(json) = json else {
        return "{}".into();
    };
    if json.trim().is_empty() {
        return "{}".into();
    }
    match format_json(json, false) {
        Some(compact) if compact == "null" => "{}".into(),
        Some(compact) => compact,
        None => json.replace(['\r', '\n'], " "),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipe::test_server;
    use std::sync::Mutex;

    struct StubHttp {
        result: Mutex<Result<HttpReply, HttpError>>,
        calls: Mutex<Vec<(HttpMethod, String, Option<String>, Option<String>)>>,
    }

    impl StubHttp {
        fn reply(status: u16, body: &str) -> Self {
            Self {
                result: Mutex::new(Ok(HttpReply {
                    status,
                    body: body.into(),
                })),
                calls: Mutex::new(Vec::new()),
            }
        }
        fn error(message: &str) -> Self {
            Self {
                result: Mutex::new(Err(HttpError::new(message))),
                calls: Mutex::new(Vec::new()),
            }
        }
        fn timeout() -> Self {
            Self {
                result: Mutex::new(Err(HttpError::timeout())),
                calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl HttpSender for StubHttp {
        fn send(
            &self,
            method: HttpMethod,
            url: &str,
            api_key: Option<&str>,
            body: Option<&str>,
            _timeout: Duration,
        ) -> Result<HttpReply, HttpError> {
            self.calls.lock().unwrap().push((
                method,
                url.to_string(),
                api_key.map(str::to_string),
                body.map(str::to_string),
            ));
            self.result.lock().unwrap().clone()
        }
    }

    const LOCAL_URL: &str = "http://127.0.0.1:47719";

    #[test]
    fn is_key_refusal_is_true_for_401_and_403() {
        assert!(is_key_refusal(Some(401)));
        assert!(is_key_refusal(Some(403)));
        assert!(!is_key_refusal(Some(404)));
        assert!(!is_key_refusal(Some(500)));
        assert!(!is_key_refusal(None));
    }

    #[test]
    fn key_refusal_sends_the_request_over_the_pipe() {
        for status in [401u16, 403] {
            let http = StubHttp::reply(status, r#"{"error":"api key not configured"}"#);
            let sent = Mutex::new(Vec::new());
            let pipe = |command: &str, _: Option<Duration>| {
                sent.lock().unwrap().push(command.to_string());
                Ok((
                    true,
                    r#"{"id":"7d3c1c55-1f0e-4a43-9a32-2f3f1b0f5a10"}"#.to_string(),
                ))
            };
            let reply = send_async(
                &http,
                LOCAL_URL,
                None,
                true,
                HttpMethod::Post,
                "/api/v1/rules",
                Some(r#"{"processName":"steam"}"#),
                &pipe,
                Duration::from_secs(100),
            )
            .unwrap();
            assert!(reply.succeeded);
            assert_eq!(reply.hint, None);
            assert_eq!(
                *sent.lock().unwrap(),
                vec![r#"ADD_RULE {"processName":"steam"}"#.to_string()]
            );
        }
    }

    #[test]
    fn other_refusal_stays_on_rest() {
        let http = StubHttp::reply(400, r#"{"error":"bad rule"}"#);
        let piped = Mutex::new(false);
        let pipe = |_: &str, _: Option<Duration>| {
            *piped.lock().unwrap() = true;
            Ok((true, "{}".to_string()))
        };
        let reply = send_async(
            &http,
            LOCAL_URL,
            None,
            true,
            HttpMethod::Post,
            "/api/v1/rules",
            Some("{}"),
            &pipe,
            Duration::from_secs(100),
        )
        .unwrap();
        assert!(!reply.succeeded);
        assert!(!*piped.lock().unwrap());
        assert!(reply.body.contains("bad rule"));
        assert_eq!(reply.hint, None);
    }

    #[test]
    fn pipe_admin_refusal_says_to_use_an_administrator_terminal() {
        let http = StubHttp::reply(403, r#"{"error":"api key not configured"}"#);
        let pipe = |_: &str, _: Option<Duration>| {
            Ok((false, r#"{"error":"unauthorized: admin required"}"#.to_string()))
        };
        let reply = send_async(
            &http,
            LOCAL_URL,
            None,
            true,
            HttpMethod::Delete,
            "/api/v1/rules/abc",
            None,
            &pipe,
            Duration::from_secs(100),
        )
        .unwrap();
        assert!(!reply.succeeded);
        assert_eq!(reply.hint.as_deref(), Some(ADMIN_HINT));
        assert!(reply.body.contains("unauthorized"));
    }

    #[test]
    fn key_refusal_with_no_pipe_to_try_says_which_variable_to_set() {
        let http = StubHttp::reply(401, r#"{"error":"unauthorized"}"#);
        let pipe = |_: &str, _: Option<Duration>| panic!("pipe must not be tried");
        let reply = send_async(
            &http,
            LOCAL_URL,
            None,
            false,
            HttpMethod::Post,
            "/api/v1/rules",
            Some("{}"),
            &pipe,
            Duration::from_secs(100),
        )
        .unwrap();
        assert!(!reply.succeeded);
        assert_eq!(reply.hint.as_deref(), Some(KEY_HINT));
        assert!(reply.hint.unwrap().contains("OPENNETLIMIT_API_KEY"));
    }

    #[test]
    fn service_down_on_rest_and_pipe_returns_the_rest_error() {
        let http = StubHttp::error("No connection could be made because the target machine actively refused it. (127.0.0.1:47719)");
        let pipe = |_: &str, _: Option<Duration>| Err(PipeError::ConnectTimeout);
        let err = send_async(
            &http,
            LOCAL_URL,
            None,
            true,
            HttpMethod::Get,
            "/api/v1/status",
            None,
            &pipe,
            Duration::from_secs(100),
        )
        .unwrap_err();
        assert!(err.message.contains("actively refused"));
    }

    #[test]
    fn rest_timeout_gets_pipe_try_then_reports_didnt_answer_in_time() {
        let http = StubHttp::timeout();
        let pipe = |_: &str, _: Option<Duration>| Err(PipeError::ConnectTimeout);
        let err = send_async(
            &http,
            LOCAL_URL,
            None,
            true,
            HttpMethod::Get,
            "/api/v1/status",
            None,
            &pipe,
            Duration::from_secs(100),
        )
        .unwrap_err();
        assert_eq!(err.message, "The OpenNetLimit-RS service didn't answer in time.");

        let sent = Mutex::new(Vec::new());
        let pipe = |command: &str, _: Option<Duration>| {
            sent.lock().unwrap().push(command.to_string());
            Ok((true, r#"{"running":true}"#.to_string()))
        };
        let reply = send_async(
            &http,
            LOCAL_URL,
            None,
            true,
            HttpMethod::Get,
            "/api/v1/status",
            None,
            &pipe,
            Duration::from_secs(100),
        )
        .unwrap();
        assert!(reply.succeeded);
        assert_eq!(*sent.lock().unwrap(), vec!["STATUS".to_string()]);
    }

    #[test]
    fn rest_down_uses_pipe_for_reads() {
        let http = StubHttp::error("refused");
        let pipe = |command: &str, _: Option<Duration>| {
            assert_eq!(command, "STATUS");
            Ok((true, r#"{"running":true}"#.to_string()))
        };
        let reply = send_async(
            &http,
            LOCAL_URL,
            None,
            true,
            HttpMethod::Get,
            "/api/v1/status",
            None,
            &pipe,
            Duration::from_secs(100),
        )
        .unwrap();
        assert!(reply.succeeded);
        assert!(reply.body.contains("running"));
    }

    #[test]
    fn admin_refusal_on_read_gets_admin_hint() {
        let http = StubHttp::error("refused");
        let pipe = |_: &str, _: Option<Duration>| {
            Ok((false, r#"{"error":"unauthorized: admin required"}"#.to_string()))
        };
        let reply = send_async(
            &http,
            LOCAL_URL,
            None,
            true,
            HttpMethod::Delete,
            "/api/v1/rules/abc",
            None,
            &pipe,
            Duration::from_secs(100),
        )
        .unwrap();
        assert_eq!(reply.hint.as_deref(), Some(ADMIN_HINT));
    }

    #[test]
    fn try_map_line_break_in_a_value_stays_off_the_pipe() {
        assert_eq!(
            try_map_to_pipe_command(
                HttpMethod::Get,
                "/api/v1/groups/Games%0D%0AREMOVE_RULE%20x",
                None
            ),
            None
        );
        assert_eq!(
            try_map_to_pipe_command(HttpMethod::Delete, "/api/v1/rules/abc%0Adef", None),
            None
        );
        assert_eq!(
            try_map_to_pipe_command(
                HttpMethod::Get,
                "/api/v1/stats/hourly?processName=steam%0ARESUME&hours=24",
                None
            ),
            None
        );
        assert_eq!(
            try_map_to_pipe_command(
                HttpMethod::Get,
                "/api/v1/connections/open?pid=1%0D2",
                None
            ),
            None
        );
    }

    #[test]
    fn try_map_stats_over_another_span_stay_on_rest() {
        assert_eq!(
            try_map_to_pipe_command(HttpMethod::Get, "/api/v1/stats/top?days=7&limit=20", None)
                .as_deref(),
            Some("STATS_TOP")
        );
        assert_eq!(
            try_map_to_pipe_command(
                HttpMethod::Get,
                "/api/v1/stats/daily?processName=steam&days=30",
                None
            )
            .as_deref(),
            Some("STATS_DAILY steam")
        );
        assert_eq!(
            try_map_to_pipe_command(HttpMethod::Get, "/api/v1/stats/top?days=30&limit=20", None),
            None
        );
        assert_eq!(
            try_map_to_pipe_command(HttpMethod::Get, "/api/v1/stats/top?days=7&limit=5", None),
            None
        );
        assert_eq!(
            try_map_to_pipe_command(
                HttpMethod::Get,
                "/api/v1/stats/hourly?processName=steam&hours=48",
                None
            ),
            None
        );
        assert_eq!(
            try_map_to_pipe_command(
                HttpMethod::Get,
                "/api/v1/stats/daily?processName=steam&days=7",
                None
            ),
            None
        );
    }

    #[test]
    fn reply_timeout_gives_pause_and_resume_longer() {
        assert_eq!(
            reply_timeout_for("PAUSE {\"stayPaused\":false}"),
            ENGINE_REPLY_TIMEOUT
        );
        assert_eq!(reply_timeout_for("RESUME"), ENGINE_REPLY_TIMEOUT);
        assert_eq!(reply_timeout_for("STATUS"), DEFAULT_REPLY_TIMEOUT);
    }

    #[test]
    fn try_map_maps_read_and_write_endpoints() {
        let map = |m, p: &str, b: Option<&str>| try_map_to_pipe_command(m, p, b);
        assert_eq!(map(HttpMethod::Get, "/api/v1/status", None).as_deref(), Some("STATUS"));
        assert_eq!(map(HttpMethod::Get, "/health", None).as_deref(), Some("STATUS"));
        assert_eq!(map(HttpMethod::Get, "/api/v1/snapshot", None).as_deref(), Some("SNAPSHOT"));
        assert_eq!(map(HttpMethod::Get, "/api/v1/processes", None).as_deref(), Some("PROCESSES"));
        assert_eq!(map(HttpMethod::Get, "/api/v1/rules", None).as_deref(), Some("RULES"));
        assert_eq!(map(HttpMethod::Get, "/api/v1/quotas", None).as_deref(), Some("QUOTAS"));
        assert_eq!(map(HttpMethod::Get, "/api/v1/alerts/events", None).as_deref(), Some("ALERT_EVENTS"));
        assert_eq!(map(HttpMethod::Get, "/api/v1/groups", None).as_deref(), Some("GROUPS"));
        assert_eq!(map(HttpMethod::Get, "/api/v1/connections", None).as_deref(), Some("CONNECTION_LOG"));
        assert_eq!(
            map(HttpMethod::Get, "/api/v1/connections/history", None).as_deref(),
            Some("CONNECTION_HISTORY {}")
        );
        assert_eq!(
            map(HttpMethod::Get, "/api/v1/connections/history?days=3&process=steam", None).as_deref(),
            Some(r#"CONNECTION_HISTORY {"days":3,"process":"steam"}"#)
        );
        assert_eq!(map(HttpMethod::Get, "/api/v1/hosts", None).as_deref(), Some("HOSTS {}"));
        assert_eq!(
            map(HttpMethod::Get, "/api/v1/hosts?days=30&limit=10", None).as_deref(),
            Some(r#"HOSTS {"days":30,"limit":10}"#)
        );
        assert_eq!(map(HttpMethod::Get, "/api/v1/quality", None).as_deref(), Some("QUALITY"));
        assert_eq!(
            map(HttpMethod::Get, "/api/v1/quality/latency?hours=24", None).as_deref(),
            Some(r#"LATENCY_HISTORY {"hours":24}"#)
        );
        assert_eq!(
            map(HttpMethod::Post, "/api/v1/speedtest", Some("")).as_deref(),
            Some("RUN_SPEED_TEST")
        );
        assert_eq!(
            map(HttpMethod::Put, "/api/v1/quality", Some(r#"{"pingTarget":"8.8.4.4"}"#)).as_deref(),
            Some(r#"SET_QUALITY {"pingTarget":"8.8.4.4"}"#)
        );
        assert_eq!(map(HttpMethod::Get, "/api/v1/alerts/new-apps", None).as_deref(), Some("NEW_APP_ALERTS"));
        assert_eq!(
            map(HttpMethod::Put, "/api/v1/alerts/new-apps", Some(r#"{"enabled":false}"#)).as_deref(),
            Some(r#"SET_NEW_APP_ALERTS {"enabled":false}"#)
        );
        assert_eq!(map(HttpMethod::Get, "/api/v1/ip-names", None).as_deref(), Some("IP_NAMES"));
        assert_eq!(
            map(HttpMethod::Put, "/api/v1/ip-names", Some(r#"{"ip":"192.168.1.10","name":"Home server"}"#)).as_deref(),
            Some(r#"SET_IP_NAME {"ip":"192.168.1.10","name":"Home server"}"#)
        );
        assert_eq!(map(HttpMethod::Get, "/api/v1/url-log", None).as_deref(), Some("URL_LOG"));
        assert_eq!(
            map(HttpMethod::Get, "/api/v1/url-log?days=3&direction=out&process=msedge&search=example", None).as_deref(),
            Some(r#"URL_LOG {"days":3,"direction":"out","process":"msedge","search":"example"}"#)
        );
        assert_eq!(
            map(HttpMethod::Put, "/api/v1/url-log", Some(r#"{"urlLogging":true}"#)).as_deref(),
            Some(r#"SET_URL_LOGGING {"urlLogging":true}"#)
        );
        assert_eq!(map(HttpMethod::Delete, "/api/v1/url-log", None).as_deref(), Some("CLEAR_URL_LOG"));
        assert_eq!(map(HttpMethod::Get, "/api/v1/ports", None).as_deref(), Some("PORTS"));
        assert_eq!(map(HttpMethod::Get, "/api/v1/ports?port=443", None).as_deref(), Some("PORTS 443"));
        assert_eq!(map(HttpMethod::Get, "/api/v1/ports?port=", None).as_deref(), Some("PORTS"));
        assert_eq!(map(HttpMethod::Get, "/api/v1/connections/open?pid=1234", None).as_deref(), Some("CONNECTIONS 1234"));
        assert_eq!(map(HttpMethod::Get, "/api/v1/connections/open", None).as_deref(), Some("CONNECTIONS"));
        assert_eq!(map(HttpMethod::Get, "/api/v1/groups/My%20Group", None).as_deref(), Some("GROUP_RULES My Group"));
        assert_eq!(map(HttpMethod::Get, "/api/v1/ask", None).as_deref(), Some("ASK"));
        assert_eq!(map(HttpMethod::Get, "/api/v1/pc-limit", None).as_deref(), Some("PC_LIMIT"));
        assert_eq!(map(HttpMethod::Get, "/api/v1/stats/hourly?processName=steam&hours=24", None).as_deref(), Some("STATS_HOURLY steam"));
        assert_eq!(map(HttpMethod::Get, "/api/v1/stats/hourly?processName=&hours=24", None).as_deref(), Some("STATS_HOURLY"));
        assert_eq!(map(HttpMethod::Post, "/api/v1/engine/pause?stay=True", None).as_deref(), Some("PAUSE {\"stayPaused\":true}"));
        assert_eq!(map(HttpMethod::Post, "/api/v1/engine/pause?stay=false", None).as_deref(), Some("PAUSE {\"stayPaused\":false}"));
        assert_eq!(map(HttpMethod::Post, "/api/v1/engine/resume", None).as_deref(), Some("RESUME"));
        assert_eq!(map(HttpMethod::Post, "/api/v1/ask/answer", Some(r#"{"id":"x"}"#)).as_deref(), Some(r#"ASK_ANSWER {"id":"x"}"#));
        assert_eq!(map(HttpMethod::Post, "/api/v1/rules/import", Some("[]")).as_deref(), Some("IMPORT_RULES []"));
        assert_eq!(map(HttpMethod::Put, "/api/v1/ask", Some(r#"{"enabled":true}"#)).as_deref(), Some(r#"SET_ASK_MODE {"enabled":true}"#));
        assert_eq!(map(HttpMethod::Put, "/api/v1/pc-limit", Some(r#"{"downloadBytesPerSecond":1}"#)).as_deref(), Some(r#"SET_PC_LIMIT {"downloadBytesPerSecond":1}"#));
        assert_eq!(map(HttpMethod::Delete, "/api/v1/rules/abc-123", None).as_deref(), Some("REMOVE_RULE abc-123"));
        assert_eq!(
            map(HttpMethod::Delete, "/api/v1/pc-limit", None).as_deref(),
            Some("CHANGE_PC_LIMIT {\"downloadBytesPerSecond\":0,\"uploadBytesPerSecond\":0}")
        );

        let add = map(HttpMethod::Post, "/api/v1/rules", Some("{\n  \"processName\": \"steam\"\n}"));
        assert_eq!(add.as_deref(), Some("ADD_RULE {\"processName\":\"steam\"}"));
        assert!(!add.unwrap().contains('\n'));

        assert_eq!(map(HttpMethod::Get, "/api/v1/stats/hourly?processName=&hours=24&format=csv", None), None);
        assert_eq!(map(HttpMethod::Post, "/api/v1/rules/import?replace=True", Some("[]")), None);
        assert_eq!(map(HttpMethod::Post, "/api/v1/rules/import?replace=False", Some("[]")).as_deref(), Some("IMPORT_RULES []"));
    }

    #[test]
    fn can_fallback_only_for_loopback_without_explicit_api_key() {
        assert!(can_fallback_to_local_pipe("http://127.0.0.1:47719", None));
        assert!(can_fallback_to_local_pipe("http://localhost:47719", Some("")));
        assert!(can_fallback_to_local_pipe("http://[::1]:47719", None));
        assert!(can_fallback_to_local_pipe("http://127.0.0.2:47719", Some("  ")));
        assert!(!can_fallback_to_local_pipe("http://127.0.0.1:47719", Some("explicit-key")));
        assert!(!can_fallback_to_local_pipe("http://192.168.1.10:47719", None));
        assert!(!can_fallback_to_local_pipe("not-a-url", None));
        assert!(!can_fallback_to_local_pipe("ftp://127.0.0.1/", None));
    }

    #[test]
    fn compact_json_matches_csharp() {
        assert_eq!(compact_json(None), "{}");
        assert_eq!(compact_json(Some("")), "{}");
        assert_eq!(compact_json(Some("  \n ")), "{}");
        assert_eq!(compact_json(Some("null")), "{}");
        assert_eq!(compact_json(Some("{\n \"a\": 1\n}")), "{\"a\":1}");
        assert_eq!(compact_json(Some("not\njson\r\nhere")), "not json  here");
    }

    #[test]
    fn escape_and_unescape_data_string() {
        assert_eq!(escape_data_string("My Group"), "My%20Group");
        assert_eq!(escape_data_string("a&b=c"), "a%26b%3Dc");
        assert_eq!(escape_data_string("caf\u{e9}"), "caf%C3%A9");
        assert_eq!(escape_data_string("a-b_c.d~e"), "a-b_c.d~e");
        assert_eq!(unescape_data_string("My%20Group"), "My Group");
        assert_eq!(unescape_data_string("caf%C3%A9"), "caf\u{e9}");
        assert_eq!(unescape_data_string("plain"), "plain");
    }

    #[test]
    fn error_of_reads_only_string_error_property() {
        assert_eq!(error_of(r#"{"error":"bad"}"#).as_deref(), Some("bad"));
        assert_eq!(error_of(r#"{"error":5}"#), None);
        assert_eq!(error_of("plain"), None);
        assert_eq!(error_of(""), None);
        assert_eq!(error_of(r#"{"ok":true}"#), None);
        assert!(is_error_reply(r#"{"error":"bad"}"#));
        assert!(!is_error_reply(r#"{"ok":true}"#));
        assert!(is_admin_refusal(r#"{"error":"Unauthorized: admin required"}"#));
        assert!(!is_admin_refusal(r#"{"error":"bad"}"#));
    }

    #[test]
    fn send_command_round_trips_over_a_real_named_pipe() {
        let pipe_name = format!("OpenNetLimit-Test-RT-{}", std::process::id());
        let received = std::sync::Arc::new(Mutex::new(String::new()));
        let received_server = received.clone();
        let server = test_server::start(&pipe_name, move |conn| {
            let mut conn = conn;
            if let Some(line) = conn.read_line() {
                *received_server.lock().unwrap() = line;
            }
            conn.write_line(r#"{"running":true,"activeRules":3}"#);
        });
        let (ok, body) = send_command("STATUS", &pipe_name, 2000, None).unwrap();
        server.join().unwrap();
        assert_eq!(*received.lock().unwrap(), "STATUS");
        assert!(ok);
        assert!(body.contains("\"running\":true"));
    }

    #[test]
    fn send_command_flags_json_error_payload_as_failure() {
        let pipe_name = format!("OpenNetLimit-Test-Err-{}", std::process::id());
        let server = test_server::start(&pipe_name, move |mut conn| {
            let _ = conn.read_line();
            conn.write_line(r#"{"error":"unauthorized: admin required"}"#);
        });
        let (ok, body) = send_command("RESUME", &pipe_name, 2000, None).unwrap();
        server.join().unwrap();
        assert!(!ok);
        assert!(body.contains("unauthorized"));
    }

    #[test]
    fn send_command_reply_that_never_comes_times_out() {
        let pipe_name = format!("OpenNetLimit-Test-Slow-{}", std::process::id());
        let server = test_server::start(&pipe_name, move |mut conn| {
            let _ = conn.read_line();
            std::thread::sleep(Duration::from_millis(800));
        });
        let started = std::time::Instant::now();
        let err = send_command(
            "STATUS",
            &pipe_name,
            2000,
            Some(Duration::from_millis(200)),
        )
        .unwrap_err();
        assert!(matches!(err, PipeError::ReplyTimeout(_)));
        assert_eq!(
            err.message(),
            "The OpenNetLimit-RS service didn't answer within 0 seconds."
        );
        assert!(started.elapsed() < Duration::from_millis(700));
        server.join().unwrap();
    }

    #[test]
    fn send_command_closed_without_reply_is_an_error() {
        let pipe_name = format!("OpenNetLimit-Test-Close-{}", std::process::id());
        let server = test_server::start(&pipe_name, move |mut conn| {
            let _ = conn.read_line();
        });
        let err = send_command("STATUS", &pipe_name, 2000, None).unwrap_err();
        assert_eq!(err, PipeError::Closed);
        assert_eq!(
            err.message(),
            "The OpenNetLimit-RS service closed the pipe without replying."
        );
        server.join().unwrap();
    }

    #[test]
    fn send_command_missing_pipe_times_out_connecting() {
        let pipe_name = format!("OpenNetLimit-Test-Absent-{}", std::process::id());
        let started = std::time::Instant::now();
        let err = send_command("STATUS", &pipe_name, 100, None).unwrap_err();
        assert_eq!(err, PipeError::ConnectTimeout);
        assert_eq!(err.message(), "The operation has timed out.");
        assert!(started.elapsed() >= Duration::from_millis(80));
    }

    #[test]
    fn send_command_lets_the_service_identify_the_caller_but_not_act_as_it() {
        let pipe_name = format!("OpenNetLimit-Test-Level-{}", std::process::id());
        let level = std::sync::Arc::new(Mutex::new(None));
        let level_server = level.clone();
        let server = test_server::start(&pipe_name, move |mut conn| {
            let _ = conn.read_line();
            // The client opened with SECURITY_IDENTIFICATION; confirm through the server's
            // impersonation token that the client can only be identified.
            *level_server.lock().unwrap() = conn.client_impersonation_level();
            conn.write_line("Identification");
        });
        let (ok, body) = send_command("STATUS", &pipe_name, 2000, Some(Duration::from_secs(10))).unwrap();
        server.join().unwrap();
        assert!(ok);
        assert_eq!(body, "Identification");
        let measured_level = *level.lock().unwrap();
        if let Some(level) = measured_level {
            // TokenImpersonationLevel: 0 Anonymous, 1 Identification, 2 Impersonation, 3 Delegation.
            assert_eq!(level, 1);
        }
    }
}
