//! Watches `Microsoft-Windows-DNS-Client` ETW Events 3006 and 3008 so domain rules still know
//! the names an address was looked up by when the lookup never crosses the wire as UDP/53
//! (DNS-over-HTTPS, DNS-over-TCP, or a resolver hidden from the packet sniffer).
//!
//! The events feed the same [`DnsDomainCache`] the packet interceptor fills from UDP/53 answers.
//! Starting the real-time ETW session degrades cleanly to port-53 parsing when session limits or
//! permissions refuse it, and can be turned off with `OPENNETLIMIT_ETW_DNS=0`.

use crate::monitoring::dns_domain_cache::{DnsDomainCache, MAX_NAMES_PER_ADDRESS};
use crate::monitoring::dns_response_parser::DnsRecord;
use crate::sys::Guid;
use parking_lot::Mutex;
use std::any::Any;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Opt-out switch for ETW DNS attribution. Anything but 0/false/off/no (or empty) enables it.
pub const ENABLE_ENV_VAR: &str = "OPENNETLIMIT_ETW_DNS";
/// `Microsoft-Windows-DNS-Client` provider GUID.
pub const DNS_CLIENT_PROVIDER_ID: Guid = Guid::new(
    0x1C95_126E,
    0x7EEA,
    0x49A9,
    [0xA3, 0xFE, 0xA3, 0x78, 0xB0, 0x3D, 0xDB, 0x4D],
);
/// Event 3006: a DNS query was initiated.
pub const EVENT_ID_QUERY_INITIATED: u16 = 3006;
/// Event 3008: a DNS query completed.
pub const EVENT_ID_QUERY_COMPLETED: u16 = 3008;
pub const ERROR_ACCESS_DENIED: u32 = 5;
pub const ERROR_ALREADY_EXISTS: u32 = 183;
pub const ERROR_NO_SYSTEM_RESOURCES: u32 = 1450;
const DEFAULT_ETW_TTL: Duration = Duration::from_secs(30 * 60);
const SESSION_NAME: &str = "OpenNetLimit-DnsClient";

/// Parsed Event 3006 payload (DNS query initiated).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtwDnsQueryEvent {
    pub query_name: String,
    pub query_type: u32,
    pub query_options: u64,
    pub server_list: String,
    pub is_network_query: u32,
    pub network_query_index: u32,
    pub interface_index: u32,
    pub is_async_query: u32,
}

/// Parsed Event 3008 payload (DNS query completed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtwDnsCompletedEvent {
    pub query_name: String,
    pub query_type: u32,
    pub query_options: u64,
    pub query_status: u32,
    pub query_results: String,
}

/// Parses `Microsoft-Windows-DNS-Client` Event 3006/3008 user-data buffers and the
/// semicolon-delimited `QueryResults` strings into records for [`DnsDomainCache`].
pub struct EtwDnsParser;

impl EtwDnsParser {
    /// Parses a raw Event 3006 `EVENT_RECORD.UserData` buffer: `QueryName (UTF-16Z),
    /// QueryType (u32), QueryOptions (u64), ServerList (UTF-16Z), IsNetworkQuery (u32),
    /// NetworkQueryIndex (u32), InterfaceIndex (u32), IsAsyncQuery (u32)`.
    pub fn try_parse_event_3006(user_data: &[u8]) -> Option<EtwDnsQueryEvent> {
        let mut offset = 0usize;
        let query_name = read_utf16z(user_data, &mut offset)?;
        let query_type = read_u32(user_data, &mut offset)?;
        let query_options = read_u64(user_data, &mut offset)?;
        let server_list = read_utf16z(user_data, &mut offset)?;
        let is_network_query = read_u32(user_data, &mut offset)?;
        let network_query_index = read_u32(user_data, &mut offset)?;
        let interface_index = read_u32(user_data, &mut offset)?;
        let is_async_query = read_u32(user_data, &mut offset)?;
        Some(EtwDnsQueryEvent {
            query_name: normalize_domain(&query_name),
            query_type,
            query_options,
            server_list: server_list.trim().to_string(),
            is_network_query,
            network_query_index,
            interface_index,
            is_async_query,
        })
    }

    /// Parses a raw Event 3008 `EVENT_RECORD.UserData` buffer: `QueryName (UTF-16Z),
    /// QueryType (u32), QueryOptions (u64), QueryStatus (u32), QueryResults (UTF-16Z)`.
    pub fn try_parse_event_3008(user_data: &[u8]) -> Option<EtwDnsCompletedEvent> {
        let mut offset = 0usize;
        let query_name = read_utf16z(user_data, &mut offset)?;
        let query_type = read_u32(user_data, &mut offset)?;
        let query_options = read_u64(user_data, &mut offset)?;
        let query_status = read_u32(user_data, &mut offset)?;
        let query_results = read_utf16z(user_data, &mut offset)?;
        Some(EtwDnsCompletedEvent {
            query_name: normalize_domain(&query_name),
            query_type,
            query_options,
            query_status,
            query_results,
        })
    }

    /// Converts Event 3008 `query_name` and semicolon-separated `query_results` (bare IPv4/IPv6,
    /// IPv4-mapped IPv6 `::ffff:a.b.c.d`, `type: 1`/`type: 28` address records and `type: 5`
    /// CNAME aliases) into records for [`DnsDomainCache`].
    pub fn parse_query_results(
        query_name: &str,
        query_results: &str,
        ttl: Option<Duration>,
    ) -> Vec<DnsRecord> {
        let domain = normalize_domain(query_name);
        if domain.is_empty() || is_ip_literal(&domain) || query_results.trim().is_empty() {
            return Vec::new();
        }

        let mut addresses: Vec<IpAddr> = Vec::new();
        let mut seen_addresses: HashSet<IpAddr> = HashSet::new();
        let mut aliases: Vec<String> = Vec::new();
        let mut seen_aliases: HashSet<String> = HashSet::new();
        seen_aliases.insert(domain.to_lowercase());

        let effective_ttl = ttl.unwrap_or(DEFAULT_ETW_TTL);
        for raw_token in query_results.split(';') {
            let token = raw_token.trim();
            if token.is_empty() {
                continue;
            }
            if token.len() >= 5 && token.as_bytes()[..5].eq_ignore_ascii_case(b"type:") {
                parse_typed_token(
                    token[5..].trim(),
                    &mut addresses,
                    &mut seen_addresses,
                    &mut aliases,
                    &mut seen_aliases,
                );
                continue;
            }
            if let Some(ip) = try_parse_address(token) {
                if seen_addresses.insert(ip) {
                    addresses.push(ip);
                }
            }
        }

        if addresses.is_empty() {
            return Vec::new();
        }

        let mut records = Vec::with_capacity(addresses.len() * (1 + aliases.len()));
        for ip in addresses {
            // The requested domain comes first, so lookup_domain(ip) shows what the app asked for.
            records.push(DnsRecord {
                domain: domain.clone(),
                address: ip,
                ttl: effective_ttl,
                is_alias: false,
            });
            for alias in &aliases {
                records.push(DnsRecord {
                    domain: alias.clone(),
                    address: ip,
                    ttl: effective_ttl,
                    is_alias: true,
                });
            }
        }
        records
    }

    /// Trims and validates a domain name, dropping whitespace, control characters and names over
    /// 255 characters. Case is kept.
    pub fn normalize_domain(raw: &str) -> String {
        let trimmed = raw.trim().trim_end_matches('.');
        if trimmed.is_empty() || trimmed.chars().count() > 255 {
            return String::new();
        }
        if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return String::new();
        }
        trimmed.to_string()
    }
}

pub fn normalize_domain(raw: &str) -> String {
    EtwDnsParser::normalize_domain(raw)
}

fn parse_typed_token(
    rest: &str,
    addresses: &mut Vec<IpAddr>,
    seen_addresses: &mut HashSet<IpAddr>,
    aliases: &mut Vec<String>,
    seen_aliases: &mut HashSet<String>,
) {
    if rest.is_empty() {
        return;
    }
    let sep = rest.find(char::is_whitespace).unwrap_or(rest.len());
    let type_text = &rest[..sep];
    if type_text.is_empty() || !type_text.bytes().all(|b| b.is_ascii_digit()) {
        return;
    }
    let Ok(record_type) = type_text.parse::<i32>() else {
        return;
    };
    let value = rest[sep..].trim();
    if value.is_empty() {
        return;
    }
    match record_type {
        // A / AAAA
        1 | 28 => {
            if let Some(ip) = try_parse_address(value) {
                if seen_addresses.insert(ip) {
                    addresses.push(ip);
                }
            }
        }
        // CNAME
        5 => {
            if aliases.len() < MAX_NAMES_PER_ADDRESS - 1 {
                let cname = normalize_domain(value);
                if !cname.is_empty()
                    && !is_ip_literal(&cname)
                    && seen_aliases.insert(cname.to_lowercase())
                {
                    aliases.push(cname);
                }
            }
        }
        _ => {}
    }
}

fn try_parse_address(text: &str) -> Option<IpAddr> {
    let text = text.trim();
    // Reject bare integers ("42") and shorthand IPv4 ("10.1") that some parsers accept.
    if !text.contains(':') && text.matches('.').count() != 3 {
        return None;
    }

    let parsed: IpAddr = if let Some((address, zone)) = text.split_once('%') {
        // Strip IPv6 zone/scope IDs (e.g. fe80::1%12): packet headers carry scope 0.
        if !text.contains(':')
            || zone.is_empty()
            || !zone.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        address.parse().ok()?
    } else {
        text.parse().ok()?
    };

    match parsed {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() {
                None
            } else {
                Some(IpAddr::V4(v4))
            }
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                // Event 3008 often encodes IPv4 answers as ::ffff:a.b.c.d; unwrap them so IPv4
                // packet lookups match.
                if v4.is_unspecified() {
                    None
                } else {
                    Some(IpAddr::V4(v4))
                }
            } else if v6.is_unspecified() {
                None
            } else {
                Some(IpAddr::V6(v6))
            }
        }
    }
}

/// What `System.Net.IPAddress.TryParse` accepts as an IP literal, so names like "1.2.3.4",
/// "42" or "10.1" are never cached as CNAME aliases or queried domains.
fn is_ip_literal(text: &str) -> bool {
    if text.parse::<IpAddr>().is_ok() {
        return true;
    }
    if let Some((address, zone)) = text.split_once('%') {
        if !zone.is_empty()
            && zone.bytes().all(|b| b.is_ascii_digit())
            && address.parse::<IpAddr>().is_ok()
        {
            return true;
        }
    }
    let numeric = !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'.');
    numeric
        && text
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

fn read_utf16z(data: &[u8], offset: &mut usize) -> Option<String> {
    let start = *offset;
    if start + 2 > data.len() {
        return None;
    }
    let mut pos = start;
    while pos + 1 < data.len() {
        if data[pos] == 0 && data[pos + 1] == 0 {
            let units: Vec<u16> = data[start..pos]
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect();
            *offset = pos + 2;
            return Some(String::from_utf16_lossy(&units));
        }
        pos += 2;
    }
    None
}

fn read_u32(data: &[u8], offset: &mut usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    if end > data.len() {
        return None;
    }
    let value = u32::from_le_bytes([data[*offset], data[*offset + 1], data[*offset + 2], data[*offset + 3]]);
    *offset = end;
    Some(value)
}

fn read_u64(data: &[u8], offset: &mut usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    if end > data.len() {
        return None;
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&data[*offset..end]);
    *offset = end;
    Some(u64::from_le_bytes(bytes))
}

/// Result of starting a real-time ETW trace session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtwSessionStartResult {
    pub started: bool,
    pub error_code: u32,
    pub degraded_reason: Option<String>,
}

impl EtwSessionStartResult {
    pub fn ok() -> Self {
        Self {
            started: true,
            error_code: 0,
            degraded_reason: None,
        }
    }

    pub fn failed(error_code: u32, degraded_reason: Option<String>) -> Self {
        Self {
            started: false,
            error_code,
            degraded_reason,
        }
    }
}

/// What the native ETW record callback passes on: event ID, version and user data.
pub type EtwRawHandler = Arc<dyn Fn(u16, u8, &[u8]) + Send + Sync>;

/// Abstraction over the native Windows ETW real-time trace session for deterministic tests.
pub trait EtwSession: Send {
    fn start(&self, on_event: EtwRawHandler) -> EtwSessionStartResult;
    fn stop(&self);
}

/// A provider and the events of it to listen to. `keyword` 0 asks for all keywords.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtwProvider {
    pub session_name: String,
    pub id: Guid,
    pub keyword: u64,
    pub event_ids: Vec<u16>,
}

fn dns_client_provider() -> EtwProvider {
    EtwProvider {
        session_name: SESSION_NAME.to_string(),
        id: DNS_CLIENT_PROVIDER_ID,
        keyword: 0,
        event_ids: vec![EVENT_ID_QUERY_INITIATED, EVENT_ID_QUERY_COMPLETED],
    }
}

struct EtwDnsState {
    dns_cache: Arc<DnsDomainCache>,
    queries_observed: AtomicU64,
    mappings_recorded: AtomicU64,
}

impl EtwDnsState {
    fn handle_event(&self, event_id: u16, user_data: &[u8]) {
        if event_id == EVENT_ID_QUERY_INITIATED {
            if let Some(query) = EtwDnsParser::try_parse_event_3006(user_data) {
                if !query.query_name.is_empty() {
                    self.queries_observed.fetch_add(1, Ordering::SeqCst);
                }
            }
            return;
        }
        if event_id == EVENT_ID_QUERY_COMPLETED {
            let Some(completed) = EtwDnsParser::try_parse_event_3008(user_data) else {
                return;
            };
            if completed.query_status != 0 {
                return;
            }
            let records = EtwDnsParser::parse_query_results(
                &completed.query_name,
                &completed.query_results,
                None,
            );
            if records.is_empty() {
                return;
            }
            self.dns_cache.record_response(&records);
            self.mappings_recorded
                .fetch_add(records.len() as u64, Ordering::SeqCst);
        }
    }
}

struct WatcherGate {
    session: Option<Box<dyn EtwSession>>,
    disposed: bool,
}

/// Consumes `Microsoft-Windows-DNS-Client` ETW Events 3006 and 3008 in real time and feeds
/// resolved IP-to-domain (and CNAME alias) mappings into [`DnsDomainCache`] alongside port-53
/// packet sniffing.
pub struct EtwDnsWatcher {
    state: Arc<EtwDnsState>,
    session_factory: Box<dyn Fn() -> Box<dyn EtwSession> + Send + Sync>,
    enabled: bool,
    gate: Mutex<WatcherGate>,
    is_running: AtomicBool,
    degraded_reason: Mutex<Option<String>>,
}

impl EtwDnsWatcher {
    pub const ENABLE_ENV_VAR: &'static str = ENABLE_ENV_VAR;

    /// The service watcher: reads `OPENNETLIMIT_ETW_DNS` and creates the native session.
    pub fn new(dns_cache: Arc<DnsDomainCache>) -> Self {
        let enabled = Self::is_enabled_from_environment(None);
        Self::with_session_factory(
            dns_cache,
            || Box::new(WindowsEtwSession::new(dns_client_provider())) as Box<dyn EtwSession>,
            enabled,
        )
    }

    pub fn with_session_factory<F>(
        dns_cache: Arc<DnsDomainCache>,
        session_factory: F,
        enabled: bool,
    ) -> Self
    where
        F: Fn() -> Box<dyn EtwSession> + Send + Sync + 'static,
    {
        Self {
            state: Arc::new(EtwDnsState {
                dns_cache,
                queries_observed: AtomicU64::new(0),
                mappings_recorded: AtomicU64::new(0),
            }),
            session_factory: Box::new(session_factory),
            enabled,
            gate: Mutex::new(WatcherGate {
                session: None,
                disposed: false,
            }),
            is_running: AtomicBool::new(false),
            degraded_reason: Mutex::new(None),
        }
    }

    /// Empty or missing means on; 0/false/off/no (any case) turns ETW DNS attribution off.
    pub fn is_enabled_from_environment(raw_value: Option<&str>) -> bool {
        let owned;
        let value = match raw_value {
            Some(value) => value,
            None => {
                owned = std::env::var(ENABLE_ENV_VAR).unwrap_or_default();
                &owned
            }
        };
        let value = value.trim();
        if value.is_empty() {
            return true;
        }
        !matches!(
            value.to_ascii_lowercase().as_str(),
            "0" | "false" | "off" | "no"
        )
    }

    pub fn is_running(&self) -> bool {
        self.is_running.load(Ordering::SeqCst)
    }

    pub fn degraded_reason(&self) -> Option<String> {
        self.degraded_reason.lock().clone()
    }

    pub fn queries_observed(&self) -> u64 {
        self.state.queries_observed.load(Ordering::SeqCst)
    }

    pub fn mappings_recorded(&self) -> u64 {
        self.state.mappings_recorded.load(Ordering::SeqCst)
    }

    /// Starts the ETW session if enabled. Never panics on ETW session limits or access denials.
    pub fn start(&self) -> bool {
        let mut gate = self.gate.lock();
        if gate.disposed {
            return false;
        }
        if self.is_running.load(Ordering::SeqCst) {
            return true;
        }
        if !self.enabled {
            *self.degraded_reason.lock() = Some(format!("Disabled via {ENABLE_ENV_VAR}"));
            return false;
        }
        if !cfg!(windows) {
            *self.degraded_reason.lock() =
                Some("ETW DNS attribution is only supported on Windows".to_string());
            return false;
        }

        let session = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            (self.session_factory)()
        })) {
            Ok(session) => session,
            Err(payload) => {
                let message = panic_message(payload);
                *self.degraded_reason.lock() = Some(format!("ETW DNS session error: {message}"));
                eprintln!(
                    "ETW DNS attribution failed to start ({message}); continuing with port-53 DNS parsing."
                );
                return false;
            }
        };

        let state = self.state.clone();
        let handler: EtwRawHandler = Arc::new(move |event_id, _version, data| {
            state.handle_event(event_id, data)
        });
        let started = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            session.start(handler)
        }));
        match started {
            Ok(result) if result.started => {
                gate.session = Some(session);
                self.is_running.store(true, Ordering::SeqCst);
                *self.degraded_reason.lock() = None;
                true
            }
            Ok(result) => {
                let reason = result
                    .degraded_reason
                    .unwrap_or_else(|| Self::describe_etw_error(result.error_code));
                *self.degraded_reason.lock() = Some(reason.clone());
                eprintln!(
                    "ETW DNS attribution unavailable ({reason}); continuing with port-53 DNS parsing."
                );
                drop(session);
                false
            }
            Err(payload) => {
                let message = panic_message(payload);
                *self.degraded_reason.lock() = Some(format!("ETW DNS session error: {message}"));
                eprintln!(
                    "ETW DNS attribution failed to start ({message}); continuing with port-53 DNS parsing."
                );
                drop(session);
                false
            }
        }
    }

    pub fn stop(&self) {
        let mut gate = self.gate.lock();
        self.stop_locked(&mut gate);
    }

    fn stop_locked(&self, gate: &mut WatcherGate) {
        let to_stop = gate.session.take();
        self.is_running.store(false, Ordering::SeqCst);
        if let Some(session) = to_stop {
            let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| session.stop()));
            if let Err(payload) = stopped {
                eprintln!(
                    "Stopping ETW DNS session failed: {}",
                    panic_message(payload)
                );
            }
            drop(session);
        }
    }

    pub fn dispose(&self) {
        let mut gate = self.gate.lock();
        if gate.disposed {
            return;
        }
        gate.disposed = true;
        self.stop_locked(&mut gate);
    }

    pub fn describe_etw_error(error_code: u32) -> String {
        match error_code {
            ERROR_NO_SYSTEM_RESOURCES => {
                "Windows ETW session limit reached (error 1450); falling back to port-53 DNS sniffing"
                    .to_string()
            }
            ERROR_ACCESS_DENIED => {
                "Administrator privileges required for ETW DNS tracing (error 5); falling back to port-53 DNS sniffing"
                    .to_string()
            }
            ERROR_ALREADY_EXISTS => {
                "ETW DNS session name is already in use (error 183); falling back to port-53 DNS sniffing"
                    .to_string()
            }
            _ => format!(
                "ETW DNS session failed with Windows error {error_code}; falling back to port-53 DNS sniffing"
            ),
        }
    }
}

impl Drop for EtwDnsWatcher {
    fn drop(&mut self) {
        self.dispose();
    }
}

fn panic_message(payload: Box<dyn Any + Send>) -> String {
    if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_string()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "unknown panic".to_string()
    }
}

#[cfg(windows)]
use native::WindowsEtwSession;

#[cfg(windows)]
mod native {
    #![allow(dead_code)]

    use super::{EtwProvider, EtwRawHandler, EtwSession, EtwSessionStartResult};
    use crate::sys::Guid;
    use parking_lot::{Condvar, Mutex};
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    const LOGGER_NAME_BUFFER_CHARS: usize = 128;
    const WNODE_FLAG_TRACED_GUID: u32 = 0x0002_0000;
    const EVENT_TRACE_REAL_TIME_MODE: u32 = 0x0000_0100;
    const EVENT_TRACE_CONTROL_STOP: u32 = 1;
    const EVENT_CONTROL_CODE_ENABLE_PROVIDER: u32 = 1;
    const TRACE_LEVEL_INFORMATION: u8 = 4;
    const PROCESS_TRACE_MODE_REAL_TIME: u32 = 0x0000_0100;
    const PROCESS_TRACE_MODE_EVENT_RECORD: u32 = 0x1000_0000;
    const INVALID_PROCESSTRACE_HANDLE: u64 = u64::MAX;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct WnodeHeader {
        pub(super) buffer_size: u32,
        pub(super) provider_id: u32,
        pub(super) historical_context: u64,
        pub(super) time_stamp: i64,
        pub(super) guid: Guid,
        pub(super) client_context: u32,
        pub(super) flags: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct EventTraceProperties {
        pub(super) wnode: WnodeHeader,
        pub(super) buffer_size: u32,
        pub(super) minimum_buffers: u32,
        pub(super) maximum_buffers: u32,
        pub(super) maximum_file_size: u32,
        pub(super) log_file_mode: u32,
        pub(super) flush_timer: u32,
        pub(super) enable_flags: u32,
        pub(super) age_limit: i32,
        pub(super) number_of_buffers: u32,
        pub(super) free_buffers: u32,
        pub(super) events_lost: u32,
        pub(super) buffers_written: u32,
        pub(super) log_buffers_lost: u32,
        pub(super) real_time_buffers_lost: u32,
        pub(super) logger_thread_id: usize,
        pub(super) log_file_name_offset: u32,
        pub(super) logger_name_offset: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct EventDescriptor {
        pub(super) id: u16,
        pub(super) version: u8,
        pub(super) channel: u8,
        pub(super) level: u8,
        pub(super) opcode: u8,
        pub(super) task: u16,
        pub(super) keyword: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct EventHeader {
        pub(super) size: u16,
        pub(super) header_type: u16,
        pub(super) flags: u16,
        pub(super) event_property: u16,
        pub(super) thread_id: u32,
        pub(super) process_id: u32,
        pub(super) time_stamp: i64,
        pub(super) provider_id: Guid,
        pub(super) event_descriptor: EventDescriptor,
        pub(super) processor_time: u64,
        pub(super) activity_id: Guid,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct EtwBufferContext {
        pub(super) processor_number: u8,
        pub(super) alignment: u8,
        pub(super) logger_id: u16,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct EventRecord {
        pub(super) event_header: EventHeader,
        pub(super) buffer_context: EtwBufferContext,
        pub(super) extended_data_count: u16,
        pub(super) user_data_length: u16,
        pub(super) extended_data: *mut c_void,
        pub(super) user_data: *mut c_void,
        pub(super) user_context: *mut c_void,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct EventTraceHeader {
        pub(super) size: u16,
        pub(super) field_type_flags: u16,
        pub(super) version: u32,
        pub(super) thread_id: u32,
        pub(super) process_id: u32,
        pub(super) time_stamp: i64,
        pub(super) guid: Guid,
        pub(super) kernel_time: u32,
        pub(super) user_time: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct EventTrace {
        pub(super) header: EventTraceHeader,
        pub(super) instance_id: u32,
        pub(super) parent_instance_id: u32,
        pub(super) parent_guid: Guid,
        pub(super) mof_data: *mut c_void,
        pub(super) mof_length: u32,
        pub(super) client_context: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct SystemTime {
        pub(super) year: u16,
        pub(super) month: u16,
        pub(super) day_of_week: u16,
        pub(super) day: u16,
        pub(super) hour: u16,
        pub(super) minute: u16,
        pub(super) second: u16,
        pub(super) milliseconds: u16,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct TimeZoneInformation {
        pub(super) bias: i32,
        pub(super) standard_name: [u16; 32],
        pub(super) standard_date: SystemTime,
        pub(super) standard_bias: i32,
        pub(super) daylight_name: [u16; 32],
        pub(super) daylight_date: SystemTime,
        pub(super) daylight_bias: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct TraceLogfileHeader {
        pub(super) buffer_size: u32,
        pub(super) version: u32,
        pub(super) provider_version: u32,
        pub(super) number_of_processors: u32,
        pub(super) end_time: i64,
        pub(super) timer_resolution: u32,
        pub(super) maximum_file_size: u32,
        pub(super) log_file_mode: u32,
        pub(super) buffers_written: u32,
        pub(super) log_instance_guid: Guid,
        pub(super) logger_name: *mut u16,
        pub(super) log_file_name: *mut u16,
        pub(super) time_zone: TimeZoneInformation,
        pub(super) boot_time: i64,
        pub(super) perf_freq: i64,
        pub(super) start_time: i64,
        pub(super) reserved_flags: u32,
        pub(super) buffers_lost: u32,
    }

    pub(super) type EventRecordCallback = unsafe extern "system" fn(*mut EventRecord);
    pub(super) type BufferCallback = unsafe extern "system" fn(*mut EventTraceLogfileW) -> u32;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct EventTraceLogfileW {
        pub(super) log_file_name: *mut u16,
        pub(super) logger_name: *mut u16,
        pub(super) current_time: i64,
        pub(super) buffers_read: u32,
        pub(super) process_trace_mode: u32,
        pub(super) current_event: EventTrace,
        pub(super) logfile_header: TraceLogfileHeader,
        pub(super) buffer_callback: Option<BufferCallback>,
        pub(super) buffer_size: u32,
        pub(super) filled: u32,
        pub(super) events_lost: u32,
        pub(super) event_record_callback: Option<EventRecordCallback>,
        pub(super) is_kernel_trace: u32,
        pub(super) context: *mut c_void,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn StartTraceW(
            trace_handle: *mut u64,
            instance_name: *const u16,
            properties: *mut EventTraceProperties,
        ) -> u32;
        fn ControlTraceW(
            trace_handle: u64,
            instance_name: *const u16,
            properties: *mut EventTraceProperties,
            control_code: u32,
        ) -> u32;
        fn EnableTraceEx2(
            trace_handle: u64,
            provider_id: *const Guid,
            control_code: u32,
            level: u8,
            match_any_keyword: u64,
            match_all_keyword: u64,
            timeout: u32,
            enable_parameters: *const c_void,
        ) -> u32;
        fn OpenTraceW(logfile: *mut EventTraceLogfileW) -> u64;
        fn ProcessTrace(
            handle_array: *const u64,
            handle_count: u32,
            start_time: *const c_void,
            end_time: *const c_void,
        ) -> u32;
        fn CloseTrace(trace_handle: u64) -> u32;
    }

    struct CallbackContext {
        provider_id: Guid,
        event_ids: Vec<u16>,
        on_event: EtwRawHandler,
        stopping: Arc<AtomicBool>,
    }

    unsafe extern "system" fn on_event_record(event_record: *mut EventRecord) {
        if event_record.is_null() {
            return;
        }
        // A malformed payload must never unwind across the native ProcessTrace callback.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let record = &*event_record;
            if record.user_data.is_null() || record.user_data_length == 0 {
                return;
            }
            let context_ptr = record.user_context as *const CallbackContext;
            if context_ptr.is_null() {
                return;
            }
            let context = &*context_ptr;
            if context.stopping.load(Ordering::SeqCst) {
                return;
            }
            let header = &record.event_header;
            if header.provider_id != context.provider_id {
                return;
            }
            let descriptor = &header.event_descriptor;
            if !context.event_ids.iter().any(|&id| id == descriptor.id) {
                return;
            }
            let data =
                std::slice::from_raw_parts(record.user_data as *const u8, record.user_data_length as usize);
            (context.on_event)(descriptor.id, descriptor.version, data);
        }));
    }

    unsafe extern "system" fn on_buffer_callback(logfile: *mut EventTraceLogfileW) -> u32 {
        if logfile.is_null() {
            return 1;
        }
        let context_ptr = (*logfile).context as *const CallbackContext;
        if context_ptr.is_null() {
            return 1;
        }
        if (*context_ptr).stopping.load(Ordering::SeqCst) {
            0
        } else {
            1
        }
    }

    struct Consumer {
        thread: JoinHandle<()>,
        done: Arc<(Mutex<bool>, Condvar)>,
    }

    /// Native real-time Windows ETW consumer for one provider's events.
    pub(super) struct WindowsEtwSession {
        provider: EtwProvider,
        stopping: Arc<AtomicBool>,
        session_handle: AtomicU64,
        trace_handle: AtomicU64,
        consumer: Mutex<Option<Consumer>>,
    }

    impl WindowsEtwSession {
        pub(super) fn new(provider: EtwProvider) -> Self {
            Self {
                provider,
                stopping: Arc::new(AtomicBool::new(false)),
                session_handle: AtomicU64::new(0),
                trace_handle: AtomicU64::new(INVALID_PROCESSTRACE_HANDLE),
                consumer: Mutex::new(None),
            }
        }

        fn start_session(&self, on_event: EtwRawHandler) -> EtwSessionStartResult {
            self.stopping.store(false, Ordering::SeqCst);
            let session_name = self.provider.session_name.as_str();
            let mut session_handle = 0u64;
            let mut status = start_real_time_session(session_name, &mut session_handle);
            if status == super::ERROR_ALREADY_EXISTS {
                // Clean up any orphaned real-time session left behind after an abrupt crash.
                control_stop_session(0, session_name);
                status = start_real_time_session(session_name, &mut session_handle);
            }
            if status != 0 {
                return EtwSessionStartResult::failed(status, None);
            }
            self.session_handle.store(session_handle, Ordering::SeqCst);

            let provider_id = self.provider.id;
            let status = unsafe {
                EnableTraceEx2(
                    session_handle,
                    &provider_id as *const Guid,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    TRACE_LEVEL_INFORMATION,
                    self.provider.keyword,
                    0,
                    0,
                    std::ptr::null(),
                )
            };
            if status != 0 {
                self.stop_session();
                return EtwSessionStartResult::failed(status, None);
            }

            let context = Arc::new(CallbackContext {
                provider_id: self.provider.id,
                event_ids: self.provider.event_ids.clone(),
                on_event,
                stopping: self.stopping.clone(),
            });
            let logger_name: Arc<Vec<u16>> = Arc::new(
                session_name
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect(),
            );
            let mut logfile: EventTraceLogfileW = unsafe { std::mem::zeroed() };
            logfile.logger_name = logger_name.as_ptr() as *mut u16;
            logfile.process_trace_mode =
                PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            logfile.buffer_callback = Some(on_buffer_callback as BufferCallback);
            logfile.event_record_callback = Some(on_event_record as EventRecordCallback);
            logfile.context = Arc::as_ptr(&context) as *mut c_void;

            let trace_handle = unsafe { OpenTraceW(&mut logfile) };
            if trace_handle == INVALID_PROCESSTRACE_HANDLE {
                let open_error = unsafe { crate::sys::GetLastError() };
                self.stop_session();
                return EtwSessionStartResult::failed(open_error, None);
            }
            self.trace_handle.store(trace_handle, Ordering::SeqCst);

            let done = Arc::new((Mutex::new(false), Condvar::new()));
            let done_thread = done.clone();
            let context_thread = context;
            let logger_thread = logger_name;
            let spawn_result = std::thread::Builder::new()
                .name(self.provider.session_name.clone())
                .spawn(move || {
                    // Keep the callback context and logger name alive until ProcessTrace returns.
                    let _keep_alive = (context_thread, logger_thread);
                    let handles = [trace_handle];
                    let _ = unsafe {
                        ProcessTrace(
                            handles.as_ptr(),
                            1,
                            std::ptr::null(),
                            std::ptr::null(),
                        )
                    };
                    let (lock, cv) = &*done_thread;
                    *lock.lock() = true;
                    cv.notify_all();
                });
            match spawn_result {
                Ok(thread) => {
                    *self.consumer.lock() = Some(Consumer { thread, done });
                    EtwSessionStartResult::ok()
                }
                Err(error) => {
                    let code = error
                        .raw_os_error()
                        .map(|value| value as u32)
                        .unwrap_or(super::ERROR_NO_SYSTEM_RESOURCES);
                    self.stop_session();
                    EtwSessionStartResult::failed(code, None)
                }
            }
        }

        fn stop_session(&self) {
            self.stopping.store(true, Ordering::SeqCst);

            let session_handle = self.session_handle.swap(0, Ordering::SeqCst);
            if session_handle != 0 {
                control_stop_session(session_handle, &self.provider.session_name);
            }

            let trace_handle = self
                .trace_handle
                .swap(INVALID_PROCESSTRACE_HANDLE, Ordering::SeqCst);
            if trace_handle != INVALID_PROCESSTRACE_HANDLE {
                unsafe {
                    let _ = CloseTrace(trace_handle);
                }
            }

            let consumer = self.consumer.lock().take();
            if let Some(consumer) = consumer {
                let (done_lock, done_cv) = &*consumer.done;
                let deadline = Instant::now() + Duration::from_millis(1500);
                let mut done = done_lock.lock();
                while !*done {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let _ = done_cv.wait_for(&mut done, deadline - now);
                }
                let finished = *done;
                drop(done);
                if finished {
                    let _ = consumer.thread.join();
                }
            }
        }
    }

    impl EtwSession for WindowsEtwSession {
        fn start(&self, on_event: EtwRawHandler) -> EtwSessionStartResult {
            self.start_session(on_event)
        }

        fn stop(&self) {
            self.stop_session();
        }
    }

    impl Drop for WindowsEtwSession {
        fn drop(&mut self) {
            self.stop_session();
        }
    }

    fn wide_z(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn start_real_time_session(session_name: &str, session_handle: *mut u64) -> u32 {
        let props_size = std::mem::size_of::<EventTraceProperties>();
        let total_size = props_size + LOGGER_NAME_BUFFER_CHARS * std::mem::size_of::<u16>();
        let word_count = (total_size + 7) / 8;
        let mut buffer = vec![0u64; word_count];
        let props_ptr = buffer.as_mut_ptr() as *mut EventTraceProperties;
        let mut props: EventTraceProperties = unsafe { std::mem::zeroed() };
        props.wnode.buffer_size = total_size as u32;
        props.wnode.flags = WNODE_FLAG_TRACED_GUID;
        props.wnode.client_context = 1; // QPC clock
        props.buffer_size = 64;
        props.minimum_buffers = 2;
        props.maximum_buffers = 16;
        props.log_file_mode = EVENT_TRACE_REAL_TIME_MODE;
        props.flush_timer = 1;
        props.logger_name_offset = props_size as u32;
        unsafe {
            std::ptr::write(props_ptr, props);
            let name = wide_z(session_name);
            StartTraceW(session_handle, name.as_ptr(), props_ptr)
        }
    }

    fn control_stop_session(handle: u64, session_name: &str) -> u32 {
        let props_size = std::mem::size_of::<EventTraceProperties>();
        let total_size = props_size + LOGGER_NAME_BUFFER_CHARS * std::mem::size_of::<u16>();
        let word_count = (total_size + 7) / 8;
        let mut buffer = vec![0u64; word_count];
        let props_ptr = buffer.as_mut_ptr() as *mut EventTraceProperties;
        let mut props: EventTraceProperties = unsafe { std::mem::zeroed() };
        props.wnode.buffer_size = total_size as u32;
        props.wnode.flags = WNODE_FLAG_TRACED_GUID;
        props.logger_name_offset = props_size as u32;
        unsafe {
            std::ptr::write(props_ptr, props);
            let name = wide_z(session_name);
            ControlTraceW(handle, name.as_ptr(), props_ptr, EVENT_TRACE_CONTROL_STOP)
        }
    }
}

#[cfg(not(windows))]
struct WindowsEtwSession;

#[cfg(not(windows))]
impl WindowsEtwSession {
    fn new(_provider: EtwProvider) -> Self {
        Self
    }
}

#[cfg(not(windows))]
impl EtwSession for WindowsEtwSession {
    fn start(&self, _on_event: EtwRawHandler) -> EtwSessionStartResult {
        EtwSessionStartResult::failed(
            87,
            Some("ETW DNS attribution is only supported on Windows".to_string()),
        )
    }

    fn stop(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use onl_core::models::BandwidthRule;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::AtomicUsize;

    fn build_event_3006_payload(
        query_name: &str,
        query_type: u32,
        query_options: u64,
        server_list: &str,
        is_network_query: u32,
        network_query_index: u32,
        interface_index: u32,
        is_async_query: u32,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        write_utf16z(&mut out, query_name);
        out.extend_from_slice(&query_type.to_le_bytes());
        out.extend_from_slice(&query_options.to_le_bytes());
        write_utf16z(&mut out, server_list);
        out.extend_from_slice(&is_network_query.to_le_bytes());
        out.extend_from_slice(&network_query_index.to_le_bytes());
        out.extend_from_slice(&interface_index.to_le_bytes());
        out.extend_from_slice(&is_async_query.to_le_bytes());
        out
    }

    fn build_event_3008_payload(
        query_name: &str,
        query_type: u32,
        query_options: u64,
        query_status: u32,
        query_results: &str,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        write_utf16z(&mut out, query_name);
        out.extend_from_slice(&query_type.to_le_bytes());
        out.extend_from_slice(&query_options.to_le_bytes());
        out.extend_from_slice(&query_status.to_le_bytes());
        write_utf16z(&mut out, query_results);
        out
    }

    fn write_utf16z(out: &mut Vec<u8>, value: &str) {
        for unit in value.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out.extend_from_slice(&0u16.to_le_bytes());
    }

    #[test]
    fn native_etw_struct_sizes_match_windows_x64_abi() {
        if std::mem::size_of::<usize>() != 8 {
            return;
        }
        assert_eq!(std::mem::size_of::<native::WnodeHeader>(), 48);
        assert_eq!(std::mem::size_of::<native::EventTraceProperties>(), 120);
        assert_eq!(std::mem::size_of::<native::EventDescriptor>(), 16);
        assert_eq!(std::mem::size_of::<native::EventHeader>(), 80);
        assert_eq!(std::mem::size_of::<native::EventRecord>(), 112);
        assert_eq!(std::mem::size_of::<native::EventTrace>(), 88);
        assert_eq!(std::mem::size_of::<native::TraceLogfileHeader>(), 280);
        assert_eq!(std::mem::size_of::<native::EventTraceLogfileW>(), 448);
    }

    #[test]
    fn try_parse_event_3006_parses_valid_payload_and_rejects_truncated() {
        let payload = build_event_3006_payload(
            "api.github.com.",
            1,
            0x0001_0400_0000_0000,
            "1.1.1.1;8.8.8.8",
            1,
            0,
            12,
            1,
        );

        let parsed = EtwDnsParser::try_parse_event_3006(&payload).unwrap();
        assert_eq!(parsed.query_name, "api.github.com");
        assert_eq!(parsed.query_type, 1);
        assert_eq!(parsed.query_options, 0x0001_0400_0000_0000);
        assert_eq!(parsed.server_list, "1.1.1.1;8.8.8.8");
        assert_eq!(parsed.is_network_query, 1);
        assert_eq!(parsed.network_query_index, 0);
        assert_eq!(parsed.interface_index, 12);
        assert_eq!(parsed.is_async_query, 1);

        assert!(EtwDnsParser::try_parse_event_3006(&payload[..10]).is_none());
        assert!(EtwDnsParser::try_parse_event_3006(&[]).is_none());
    }

    #[test]
    fn try_parse_event_3008_parses_valid_payload_and_rejects_truncated() {
        let payload = build_event_3008_payload(
            "www.example.com.",
            28,
            1,
            0,
            "type:  5 cdn.example.net;::ffff:93.184.216.34;2606:2800:220:1:248:1893:25c8:1946;",
        );

        let parsed = EtwDnsParser::try_parse_event_3008(&payload).unwrap();
        assert_eq!(parsed.query_name, "www.example.com");
        assert_eq!(parsed.query_type, 28);
        assert_eq!(parsed.query_options, 1);
        assert_eq!(parsed.query_status, 0);
        assert!(parsed.query_results.contains("cdn.example.net"));

        assert!(EtwDnsParser::try_parse_event_3008(&payload[..payload.len() - 4]).is_none());
    }

    #[test]
    fn parse_query_results_handles_ipv4_ipv6_mapped_ipv6_typed_and_multi_answer_cnames() {
        let records = EtwDnsParser::parse_query_results(
            "www.example.com.",
            "type:  5 edge.cdn.net.;type: 5 origin.cdn.net;::ffff:93.184.216.34;type: 1 93.184.216.35;type: 28 2606:2800:220:1:248:1893:25c8:1946;type: 65 ignored;0.0.0.0;::;",
            None,
        );

        let cache = DnsDomainCache::new();
        cache.record_response(&records);

        let ipv4_mapped: IpAddr = "93.184.216.34".parse().unwrap();
        let ipv4_typed: IpAddr = "93.184.216.35".parse().unwrap();
        let ipv6: IpAddr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();

        assert_eq!(cache.lookup_domain(ipv4_mapped).as_deref(), Some("www.example.com"));
        assert_eq!(cache.lookup_domain(ipv4_typed).as_deref(), Some("www.example.com"));
        assert_eq!(cache.lookup_domain(ipv6).as_deref(), Some("www.example.com"));

        let domains = cache.lookup_domains(ipv4_mapped).unwrap();
        assert!(domains.iter().any(|d| d == "www.example.com"));
        assert!(domains.iter().any(|d| d == "edge.cdn.net"));
        assert!(domains.iter().any(|d| d == "origin.cdn.net"));

        // Unspecified addresses are ignored.
        assert!(cache.lookup_domain("0.0.0.0".parse().unwrap()).is_none());
        assert!(cache.lookup_domain("::".parse().unwrap()).is_none());

        // Rule matching works on both the requested hostname and a CNAME alias.
        let rule_on_primary = BandwidthRule {
            process_name: Some("chrome".into()),
            dns_domain_filter: Some("*.example.com".into()),
            ..Default::default()
        };
        let rule_on_alias = BandwidthRule {
            process_name: Some("chrome".into()),
            dns_domain_filter: Some("*.cdn.net".into()),
            ..Default::default()
        };
        let resolved = cache.lookup_domain(ipv4_mapped);
        assert!(rule_on_primary.matches_domain_aliases(resolved.as_deref(), Some(&domains)));
        assert!(rule_on_alias.matches_domain_aliases(resolved.as_deref(), Some(&domains)));
    }

    #[test]
    fn parse_query_results_rejects_ip_literals_shorthand_ipv4_and_strips_ipv6_scope_id() {
        assert!(EtwDnsParser::parse_query_results("1.1.1.1", "1.1.1.1;", None).is_empty());
        assert!(EtwDnsParser::parse_query_results("", "1.2.3.4;", None).is_empty());
        assert!(EtwDnsParser::parse_query_results(
            "example.com",
            "type: 5 alias.only;type: 16 txt=hello;",
            None
        )
        .is_empty());

        // Bare integers and shorthand IPv4 are rejected, not cached as 0.0.0.42.
        assert!(EtwDnsParser::parse_query_results(
            "example.com",
            "42;10.1;type: 1 12345;",
            None
        )
        .is_empty());

        // IPv6 scope IDs (e.g. fe80::1%12) are stripped so packet-header lookups hit.
        let scoped_records = EtwDnsParser::parse_query_results("printer.local", "fe80::1%12;", None);
        assert_eq!(scoped_records.len(), 1);
        assert_eq!(scoped_records[0].address, "fe80::1".parse::<IpAddr>().unwrap());
        let cache = DnsDomainCache::new();
        cache.record_response(&scoped_records);
        assert_eq!(
            cache.lookup_domain("fe80::1".parse().unwrap()).as_deref(),
            Some("printer.local")
        );
    }

    #[derive(Default)]
    struct FakeState {
        start_result: Mutex<Option<EtwSessionStartResult>>,
        handler: Mutex<Option<EtwRawHandler>>,
        stopped: AtomicBool,
        disposed: AtomicBool,
        factory_calls: AtomicUsize,
    }

    impl FakeState {
        fn new(start_result: EtwSessionStartResult) -> Arc<Self> {
            Arc::new(Self {
                start_result: Mutex::new(Some(start_result)),
                ..Default::default()
            })
        }

        fn emit(&self, event_id: u16, user_data: &[u8], version: u8) {
            let handler = self.handler.lock().clone();
            if let Some(handler) = handler {
                handler(event_id, version, user_data);
            }
        }

        fn stopped(&self) -> bool {
            self.stopped.load(Ordering::SeqCst)
        }

        fn disposed(&self) -> bool {
            self.disposed.load(Ordering::SeqCst)
        }
    }

    struct FakeEtwSession(Arc<FakeState>);

    impl EtwSession for FakeEtwSession {
        fn start(&self, on_event: EtwRawHandler) -> EtwSessionStartResult {
            *self.0.handler.lock() = Some(on_event);
            self.0
                .start_result
                .lock()
                .clone()
                .unwrap_or_else(EtwSessionStartResult::ok)
        }

        fn stop(&self) {
            self.0.stopped.store(true, Ordering::SeqCst);
        }
    }

    impl Drop for FakeEtwSession {
        fn drop(&mut self) {
            self.0.disposed.store(true, Ordering::SeqCst);
        }
    }

    struct ThrowingSession {
        start_panics: bool,
        stop_panics: bool,
        disposed: Arc<AtomicBool>,
    }

    impl EtwSession for ThrowingSession {
        fn start(&self, _on_event: EtwRawHandler) -> EtwSessionStartResult {
            if self.start_panics {
                panic!("start boom");
            }
            EtwSessionStartResult::ok()
        }

        fn stop(&self) {
            if self.stop_panics {
                panic!("stop boom");
            }
        }
    }

    impl Drop for ThrowingSession {
        fn drop(&mut self) {
            self.disposed.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn watcher_feeds_cache_from_events_and_degrades_cleanly_on_session_limit() {
        let cache = Arc::new(DnsDomainCache::new());
        let fake = FakeState::new(EtwSessionStartResult::ok());
        {
            let state = fake.clone();
            let factory_calls = fake.clone();
            let watcher = EtwDnsWatcher::with_session_factory(
                cache.clone(),
                move || {
                    factory_calls.factory_calls.fetch_add(1, Ordering::SeqCst);
                    Box::new(FakeEtwSession(state.clone()))
                },
                true,
            );
            assert!(watcher.start());
            assert!(watcher.is_running());
            assert!(watcher.degraded_reason().is_none());

            fake.emit(
                EVENT_ID_QUERY_INITIATED,
                &build_event_3006_payload("doh.example.org", 1, 0, "1.1.1.1", 1, 0, 1, 1),
                0,
            );
            assert_eq!(watcher.queries_observed(), 1);

            // Failed query (QueryStatus != 0) must not populate the cache.
            fake.emit(
                EVENT_ID_QUERY_COMPLETED,
                &build_event_3008_payload(
                    "nxdomain.example.org",
                    1,
                    0,
                    9003,
                    "1.2.3.4;",
                ),
                0,
            );
            assert!(cache.lookup_domain("1.2.3.4".parse().unwrap()).is_none());

            // Successful DoH query populates the cache with IPv4 and IPv6 answers.
            fake.emit(
                EVENT_ID_QUERY_COMPLETED,
                &build_event_3008_payload(
                    "doh.example.org",
                    1,
                    0,
                    0,
                    "::ffff:198.51.100.10;2001:db8::10;",
                ),
                0,
            );
            assert_eq!(
                cache.lookup_domain("198.51.100.10".parse().unwrap()).as_deref(),
                Some("doh.example.org")
            );
            assert_eq!(
                cache
                    .lookup_domain("2001:db8::10".parse::<Ipv6Addr>().unwrap().into())
                    .as_deref(),
                Some("doh.example.org")
            );
            assert_eq!(watcher.mappings_recorded(), 2);

            watcher.stop();
            assert!(!watcher.is_running());
            assert!(fake.stopped());
            assert!(fake.disposed());
        }

        // Session limit hit (ERROR_NO_SYSTEM_RESOURCES = 1450) degrades without throwing.
        let capped_state = FakeState::new(EtwSessionStartResult::failed(
            ERROR_NO_SYSTEM_RESOURCES,
            Some(EtwDnsWatcher::describe_etw_error(ERROR_NO_SYSTEM_RESOURCES)),
        ));
        let capped = {
            let state = capped_state.clone();
            EtwDnsWatcher::with_session_factory(
                cache.clone(),
                move || Box::new(FakeEtwSession(state.clone())),
                true,
            )
        };
        assert!(!capped.start());
        assert!(!capped.is_running());
        assert!(capped
            .degraded_reason()
            .unwrap()
            .contains("1450"));
        assert!(capped_state.disposed());
        capped.stop();

        // Opt-out via environment flag skips session creation entirely.
        assert!(EtwDnsWatcher::is_enabled_from_environment(Some("")));
        assert!(!EtwDnsWatcher::is_enabled_from_environment(Some("0")));
        assert!(!EtwDnsWatcher::is_enabled_from_environment(Some("false")));
        assert!(!EtwDnsWatcher::is_enabled_from_environment(Some(" OFF ")));
        assert!(EtwDnsWatcher::is_enabled_from_environment(Some("1")));
        let factory_called = Arc::new(AtomicBool::new(false));
        let called = factory_called.clone();
        let disabled = EtwDnsWatcher::with_session_factory(
            cache,
            move || {
                called.store(true, Ordering::SeqCst);
                Box::new(FakeEtwSession(FakeState::new(EtwSessionStartResult::ok())))
            },
            false,
        );
        assert!(!disabled.start());
        assert!(!factory_called.load(Ordering::SeqCst));
        assert!(disabled
            .degraded_reason()
            .unwrap()
            .contains(ENABLE_ENV_VAR));
    }

    #[test]
    fn watcher_handles_factory_start_stop_panics_idempotency_dispose_and_errors() {
        let cache = Arc::new(DnsDomainCache::new());

        // Factory panicking degrades without escaping.
        let factory_boom = EtwDnsWatcher::with_session_factory(
            cache.clone(),
            || -> Box<dyn EtwSession> { panic!("factory boom") },
            true,
        );
        assert!(!factory_boom.start());
        assert!(!factory_boom.is_running());
        assert!(factory_boom.degraded_reason().unwrap().contains("factory boom"));

        // Session.Start panicking degrades and still disposes the created session.
        let start_disposed = Arc::new(AtomicBool::new(false));
        let disposed = start_disposed.clone();
        let start_boom = EtwDnsWatcher::with_session_factory(
            cache.clone(),
            move || {
                Box::new(ThrowingSession {
                    start_panics: true,
                    stop_panics: false,
                    disposed: disposed.clone(),
                })
            },
            true,
        );
        assert!(!start_boom.start());
        assert!(!start_boom.is_running());
        assert!(start_disposed.load(Ordering::SeqCst));
        assert!(start_boom.degraded_reason().unwrap().contains("start boom"));

        // Session.Stop panicking is swallowed and still disposes the session; Start after Dispose
        // stays stopped.
        let stop_disposed = Arc::new(AtomicBool::new(false));
        let disposed = stop_disposed.clone();
        let factory_calls = Arc::new(AtomicUsize::new(0));
        let calls = factory_calls.clone();
        let watcher = EtwDnsWatcher::with_session_factory(
            cache,
            move || {
                calls.fetch_add(1, Ordering::SeqCst);
                Box::new(ThrowingSession {
                    start_panics: false,
                    stop_panics: true,
                    disposed: disposed.clone(),
                })
            },
            true,
        );
        assert!(watcher.start());
        assert!(watcher.start()); // idempotent while running
        assert_eq!(factory_calls.load(Ordering::SeqCst), 1);

        watcher.stop();
        assert!(!watcher.is_running());
        assert!(stop_disposed.load(Ordering::SeqCst));

        watcher.dispose();
        assert!(!watcher.start()); // Start after Dispose stays stopped

        // DescribeEtwError covers known and fallback error codes.
        assert!(EtwDnsWatcher::describe_etw_error(ERROR_ACCESS_DENIED).contains("Administrator"));
        assert!(EtwDnsWatcher::describe_etw_error(ERROR_ALREADY_EXISTS).contains("already in use"));
        assert!(EtwDnsWatcher::describe_etw_error(ERROR_NO_SYSTEM_RESOURCES).contains("session limit"));
        assert!(EtwDnsWatcher::describe_etw_error(999).contains("Windows error 999"));
    }

    #[test]
    fn parse_query_results_enforces_cname_cap_deduplicates_aliases_and_rejects_malformed_names() {
        let mut results = String::from(
            "type: 5 alias1.cdn.example;type: 5 alias1.cdn.example;type: 5 1.2.3.4;type: 5 root.example;",
        );
        for i in 2..=12 {
            results.push_str(&format!("type: 5 alias{i}.cdn.example;"));
        }
        results.push_str("type: 1 203.0.113.42;");

        let records = EtwDnsParser::parse_query_results("root.example", &results, None);
        assert_eq!(records.len(), MAX_NAMES_PER_ADDRESS);
        assert_eq!(records[0].domain, "root.example");
        assert!(!records[0].is_alias);

        let aliases: Vec<&str> = records[1..].iter().map(|r| r.domain.as_str()).collect();
        assert_eq!(aliases.len(), MAX_NAMES_PER_ADDRESS - 1);
        assert_eq!(
            aliases,
            vec![
                "alias1.cdn.example",
                "alias2.cdn.example",
                "alias3.cdn.example",
                "alias4.cdn.example",
                "alias5.cdn.example",
                "alias6.cdn.example",
                "alias7.cdn.example",
            ]
        );
        assert!(!aliases.contains(&"alias8.cdn.example"));
        assert!(!aliases.contains(&"1.2.3.4"));

        // Whitespace, control chars, and >255-char domain names are rejected.
        assert!(EtwDnsParser::parse_query_results("bad domain.example", "203.0.113.42;", None).is_empty());
        assert!(EtwDnsParser::parse_query_results("bad\n.example", "203.0.113.42;", None).is_empty());
        let too_long = format!("{}.com", "a".repeat(256));
        assert!(EtwDnsParser::parse_query_results(&too_long, "203.0.113.42;", None).is_empty());

        // IPv4-mapped IPv6 unwraps to IPv4, and an IPv6 literal survives intact.
        let records = EtwDnsParser::parse_query_results(
            "dual.example",
            "::ffff:203.0.113.7;2001:db8::7;",
            None,
        );
        assert_eq!(records[0].address, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)));
        assert_eq!(
            records[1].address,
            IpAddr::V6("2001:db8::7".parse::<Ipv6Addr>().unwrap())
        );
        assert_eq!(records[0].ttl, Duration::from_secs(30 * 60));
    }

    #[test]
    fn watcher_ignores_malformed_events_and_keeps_port_53_cache_entries() {
        let cache = Arc::new(DnsDomainCache::new());
        let existing: IpAddr = "93.184.216.34".parse().unwrap();
        cache.record_mapping(existing, "packet.example", None);
        let fake = FakeState::new(EtwSessionStartResult::ok());
        let state = fake.clone();
        let watcher = EtwDnsWatcher::with_session_factory(
            cache.clone(),
            move || Box::new(FakeEtwSession(state.clone())),
            true,
        );
        assert!(watcher.start());

        // Malformed/truncated events and an empty query name are ignored without panicking.
        fake.emit(EVENT_ID_QUERY_INITIATED, &[0, 1, 2], 0);
        fake.emit(EVENT_ID_QUERY_COMPLETED, &build_event_3008_payload("x", 1, 0, 0, ""), 0);
        fake.emit(EVENT_ID_QUERY_COMPLETED, &[], 0);
        assert_eq!(watcher.queries_observed(), 0);
        assert_eq!(watcher.mappings_recorded(), 0);
        assert_eq!(
            cache.lookup_domain(existing).as_deref(),
            Some("packet.example")
        );

        watcher.stop();
    }
}
