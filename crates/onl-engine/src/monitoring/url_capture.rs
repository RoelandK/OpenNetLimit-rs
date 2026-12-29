//! Advanced mode URL capture: plaintext HTTP request URLs (both directions) and TLS SNI names.
//!
//! HTTPS paths and queries are encrypted, so for TLS only the host name from the ClientHello is
//! recorded. The capture is disabled until the service turns advanced URL logging on.

use onl_core::models::{FlowKey, TransportProtocol, UrlLogEntry};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub type UrlEventHandler = Arc<dyn Fn(UrlLogEntry) + Send + Sync>;

const MAX_HTTP_BUFFER: usize = 16 * 1024;
const MAX_HTTP_FLOWS: usize = 4_096;
const STALE_AFTER: Duration = Duration::from_secs(180);

#[derive(Default)]
struct HttpFlowState {
    buffer: Vec<u8>,
    last_seen: Option<Instant>,
}

pub struct UrlCapture {
    enabled: AtomicBool,
    handler: Mutex<Option<UrlEventHandler>>,
    http: Mutex<HashMap<(FlowKey, bool), HttpFlowState>>,
}

impl Default for UrlCapture {
    fn default() -> Self {
        Self::new()
    }
}

impl UrlCapture {
    pub fn new() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            handler: Mutex::new(None),
            http: Mutex::new(HashMap::new()),
        }
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::SeqCst);
        if !enabled {
            self.http.lock().clear();
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    pub fn on_entry(&self, handler: UrlEventHandler) {
        *self.handler.lock() = Some(handler);
    }

    fn emit(&self, entry: UrlLogEntry) {
        if !self.is_enabled() {
            return;
        }
        let handler = self.handler.lock().clone();
        if let Some(handler) = handler {
            handler(entry);
        }
    }

    /// Records the host name a TLS ClientHello asked for (`https://host/`).
    #[allow(clippy::too_many_arguments)]
    pub fn log_tls(
        &self,
        is_outbound: bool,
        process_id: u32,
        process_name: &str,
        local_endpoint: &str,
        remote_endpoint: &str,
        host: &str,
    ) {
        if !self.is_enabled() {
            return;
        }
        let host = host.trim().trim_end_matches('.');
        if host.is_empty() {
            return;
        }
        self.emit(UrlLogEntry {
            timestamp: chrono::Utc::now(),
            direction: if is_outbound { "Outbound" } else { "Inbound" }.to_string(),
            process_id,
            process_name: process_name.to_string(),
            protocol: "TCP".to_string(),
            local_endpoint: local_endpoint.to_string(),
            remote_endpoint: remote_endpoint.to_string(),
            host: host.to_string(),
            url: format!("https://{host}/"),
            source: "tls".to_string(),
            ..Default::default()
        });
    }

    /// Feeds one TCP payload into the per-flow HTTP request sniffer. Complete requests emit a
    /// URL entry; non-HTTP payloads (including TLS) are ignored.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_payload(
        &self,
        flow_key: &FlowKey,
        is_outbound: bool,
        protocol: TransportProtocol,
        payload: &[u8],
        process_id: u32,
        process_name: &str,
        local_endpoint: &str,
        remote_endpoint: &str,
        fallback_host: &str,
    ) {
        if !self.is_enabled() || protocol != TransportProtocol::Tcp || payload.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut found: Vec<(String, String)> = Vec::new();
        {
            let mut flows = self.http.lock();
            if !flows.contains_key(&(*flow_key, is_outbound)) && flows.len() >= MAX_HTTP_FLOWS {
                flows.retain(|_, state| {
                    state
                        .last_seen
                        .is_none_or(|seen| now.duration_since(seen) < STALE_AFTER)
                });
                if flows.len() >= MAX_HTTP_FLOWS {
                    flows.clear();
                }
            }
            let state = flows.entry((*flow_key, is_outbound)).or_default();
            state.last_seen = Some(now);
            if state.buffer.len() + payload.len() > MAX_HTTP_BUFFER {
                state.buffer.clear();
                if payload.len() > MAX_HTTP_BUFFER {
                    return;
                }
            }
            state.buffer.extend_from_slice(payload);
            loop {
                match parse_http_request(&state.buffer, fallback_host) {
                    HttpParse::NeedMore => break,
                    HttpParse::NotHttp => {
                        state.buffer.clear();
                        break;
                    }
                    HttpParse::Request { host, url, consumed } => {
                        found.push((host, url));
                        state.buffer.drain(..consumed);
                        if state.buffer.is_empty() {
                            break;
                        }
                    }
                }
            }
        }
        for (host, url) in found {
            self.emit(UrlLogEntry {
                timestamp: chrono::Utc::now(),
                direction: if is_outbound { "Outbound" } else { "Inbound" }.to_string(),
                process_id,
                process_name: process_name.to_string(),
                protocol: "TCP".to_string(),
                local_endpoint: local_endpoint.to_string(),
                remote_endpoint: remote_endpoint.to_string(),
                host,
                url,
                source: "http".to_string(),
                ..Default::default()
            });
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum HttpParse {
    NeedMore,
    NotHttp,
    Request {
        host: String,
        url: String,
        consumed: usize,
    },
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn looks_like_method_prefix(buf: &[u8]) -> bool {
    let mut index = 0usize;
    while index < buf.len() && index < 16 && buf[index].is_ascii_uppercase() {
        index += 1;
    }
    if index == 0 {
        return false;
    }
    if index == buf.len() {
        return true;
    }
    index < 16 && buf[index] == b' '
}

fn authority_host(authority: &str) -> String {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, _)) = rest.split_once(']') {
            return host.to_string();
        }
    }
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        if !host.contains(':') && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            return host.to_string();
        }
    }
    trimmed.to_string()
}

fn parse_absolute_url(target: &str) -> Option<(String, String)> {
    let after_scheme = target.split_once("://")?.1;
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    if authority.is_empty() {
        return None;
    }
    let host = authority_host(authority);
    Some((host, target.to_string()))
}

fn parse_http_request(buf: &[u8], fallback_host: &str) -> HttpParse {
    if !looks_like_method_prefix(buf) {
        return HttpParse::NotHttp;
    }
    let Some(line_end) = find_bytes(buf, b"\r\n") else {
        return HttpParse::NeedMore;
    };
    let line = String::from_utf8_lossy(&buf[..line_end]);
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if method.is_empty()
        || target.is_empty()
        || !version.starts_with("HTTP/")
        || parts.next().is_some()
    {
        return HttpParse::NotHttp;
    }
    let headers_start = line_end + 2;
    let Some(relative_end) = find_bytes(&buf[headers_start..], b"\r\n\r\n") else {
        return HttpParse::NeedMore;
    };
    let headers_end = headers_start + relative_end;
    let consumed = headers_end + 4;
    let headers = String::from_utf8_lossy(&buf[headers_start..headers_end]);
    let mut host_header: Option<String> = None;
    for header_line in headers.split("\r\n") {
        if let Some((name, value)) = header_line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("host") {
                let value = value.trim();
                if !value.is_empty() {
                    host_header = Some(value.to_string());
                }
                break;
            }
        }
    }
    let (host, url) = if target.starts_with("http://") || target.starts_with("https://") {
        match parse_absolute_url(target) {
            Some(parsed) => parsed,
            None => return HttpParse::NotHttp,
        }
    } else {
        let authority = host_header
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| fallback_host.trim().to_string());
        if authority.is_empty() {
            return HttpParse::NotHttp;
        }
        let path = if target.starts_with('/') {
            target.to_string()
        } else {
            format!("/{target}")
        };
        (authority_host(&authority), format!("http://{authority}{path}"))
    };
    HttpParse::Request {
        host,
        url,
        consumed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::AtomicUsize;

    fn flow() -> FlowKey {
        FlowKey {
            protocol: TransportProtocol::Tcp,
            local_address: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
            local_port: 50000,
            remote_address: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            remote_port: 80,
        }
    }

    #[test]
    fn parses_plain_http_requests_in_both_directions() {
        let request = b"GET /index.html?q=1 HTTP/1.1\r\nHost: example.com:8080\r\nUser-Agent: test\r\n\r\n";
        match parse_http_request(request, "93.184.216.34") {
            HttpParse::Request { host, url, consumed } => {
                assert_eq!(host, "example.com");
                assert_eq!(url, "http://example.com:8080/index.html?q=1");
                assert_eq!(consumed, request.len());
            }
            other => panic!("{other:?}"),
        }
        let absolute = b"GET http://cdn.example.net/a.js HTTP/1.1\r\nHost: ignored\r\n\r\n";
        match parse_http_request(absolute, "") {
            HttpParse::Request { host, url, .. } => {
                assert_eq!(host, "cdn.example.net");
                assert_eq!(url, "http://cdn.example.net/a.js");
            }
            other => panic!("{other:?}"),
        }
        let no_host = b"POST /submit HTTP/1.0\r\nContent-Length: 0\r\n\r\n";
        match parse_http_request(no_host, "192.0.2.5") {
            HttpParse::Request { host, url, .. } => {
                assert_eq!(host, "192.0.2.5");
                assert_eq!(url, "http://192.0.2.5/submit");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            parse_http_request(b"HTTP/1.1 200 OK\r\n\r\n", "x"),
            HttpParse::NotHttp
        );
        assert_eq!(parse_http_request(b"GET / HTTP/1.1\r\nHost: ex", ""), HttpParse::NeedMore);
    }

    #[test]
    fn capture_emits_http_and_tls_only_when_enabled() {
        let capture = UrlCapture::new();
        let events: Arc<Mutex<Vec<UrlLogEntry>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = events.clone();
        capture.on_entry(Arc::new(move |entry| sink.lock().push(entry)));
        let key = flow();
        capture.observe_payload(&key, true, TransportProtocol::Tcp, b"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n", 7, "browser", "192.168.1.20:50000", "93.184.216.34:80", "93.184.216.34");
        capture.log_tls(true, 7, "browser", "192.168.1.20:50001", "93.184.216.34:443", "secure.example.com");
        assert!(events.lock().is_empty());

        capture.set_enabled(true);
        capture.observe_payload(&key, true, TransportProtocol::Tcp, b"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n", 7, "browser", "192.168.1.20:50000", "93.184.216.34:80", "93.184.216.34");
        capture.log_tls(true, 7, "browser", "192.168.1.20:50001", "93.184.216.34:443", "secure.example.com");
        let events = events.lock();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].source, "http");
        assert_eq!(events[0].direction, "Outbound");
        assert_eq!(events[0].url, "http://example.com/a");
        assert_eq!(events[1].source, "tls");
        assert_eq!(events[1].url, "https://secure.example.com/");
        assert_eq!(events[1].host, "secure.example.com");
    }

    #[test]
    fn split_packets_are_reassembled_and_inbound_urls_are_logged() {
        let capture = UrlCapture::new();
        capture.set_enabled(true);
        let count = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let count_sink = count.clone();
        let seen_sink = seen.clone();
        capture.on_entry(Arc::new(move |entry| {
            count_sink.fetch_add(1, Ordering::SeqCst);
            seen_sink.lock().push(entry);
        }));
        let key = flow();
        capture.observe_payload(&key, false, TransportProtocol::Tcp, b"GET /local HTTP/1.1\r\nHo", 9, "server", "192.168.1.20:8080", "192.168.1.5:44444", "192.168.1.20");
        assert_eq!(count.load(Ordering::SeqCst), 0);
        capture.observe_payload(&key, false, TransportProtocol::Tcp, b"st: home.local:8080\r\n\r\n", 9, "server", "192.168.1.20:8080", "192.168.1.5:44444", "192.168.1.20");
        assert_eq!(count.load(Ordering::SeqCst), 1);
        let entries = seen.lock();
        assert_eq!(entries[0].direction, "Inbound");
        assert_eq!(entries[0].url, "http://home.local:8080/local");
        assert_eq!(entries[0].host, "home.local");
    }
}
