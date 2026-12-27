//! Loopback HTTP server for the REST API (and the `POST /mcp` MCP endpoint), mirroring
//! `API/RestApiServer.cs`.
//!
//! The listener is a plain `std::net::TcpListener` (HTTP/1.1, one request per connection,
//! `Connection: close`). It enforces per-client request/handler/wrong-key limits before reading
//! a mutation body, caps bodies at 1 MiB, cuts off slow headers/bodies after 30 seconds and
//! replies `429`/`413`/`504` as the original does. `https://` prefixes are served over TLS
//! terminated by this server (`native-tls`/SChannel) using the certificate configured through
//! `OPENNETLIMIT_TLS_*` or [`RestApiServer::with_tls_config`], with the same HTTP handler and
//! Host/Origin checks as plain `http://` listeners. An `https://` prefix without a usable
//! certificate fails server start with a clear error, like upstream's `HttpListener.Start`.

use super::rest_client_limits::{
    RestClientLimits, REFILL_PERIOD_MS,
};
use super::rest_tls::{self, AcceptedTlsStream, TlsCertificateConfig, TlsContext};
use super::{RestApiOptions, RestApiRequest, RestApiResponse, RestApiRouter};
use crate::http_client::ParsedUrl;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::fmt;
use std::io::{BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::thread::JoinHandle;
use std::time::Duration;

pub const MAX_BODY_BYTES: usize = 1024 * 1024;
pub const LOOPBACK_CLIENT: &str = "loopback";
pub const IDLE_CLIENT_MS: i64 = 10 * 60 * 1000;
pub const PRUNE_EVERY_MS: i64 = 60 * 1000;
pub const FULL_TABLE_SCAN_EVERY_MS: i64 = 1000;
const HEADER_WAIT: Duration = Duration::from_secs(30);
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HEADER_BYTES: usize = 64 * 1024;
const ACCEPT_POLL: Duration = Duration::from_millis(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyReadError {
    TooLarge,
    Timeout,
    Io(String),
}

impl fmt::Display for BodyReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BodyReadError::TooLarge => write!(f, "request body too large"),
            BodyReadError::Timeout => write!(f, "request body timed out"),
            BodyReadError::Io(m) => write!(f, "I/O error: {m}"),
        }
    }
}

impl std::error::Error for BodyReadError {}

#[derive(Debug)]
pub enum ServerStartError {
    Bind { url: String, source: std::io::Error },
    UnsupportedUrl { url: String, reason: String },
    Tls { url: String, reason: String },
}

impl fmt::Display for ServerStartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServerStartError::Bind { url, source } => {
                write!(f, "could not listen on {url}: {source}")
            }
            ServerStartError::UnsupportedUrl { url, reason } => {
                write!(f, "unsupported listener prefix {url}: {reason}")
            }
            ServerStartError::Tls { url, reason } => {
                write!(f, "could not serve {url} over HTTPS: {reason}")
            }
        }
    }
}

impl std::error::Error for ServerStartError {}

type NewLimitsFn = Arc<dyn Fn() -> RestClientLimits + Send + Sync>;
type TickFn = Arc<dyn Fn() -> i64 + Send + Sync>;

struct ClientsState {
    map: HashMap<String, Arc<RestClientLimits>>,
    last_prune_ms: i64,
    next_full_table_scan_ms: i64,
}

struct ServerInner {
    router: Arc<RestApiRouter>,
    options: RestApiOptions,
    new_client_limits: NewLimitsFn,
    tick_ms: TickFn,
    refill_every: Option<Duration>,
    max_clients: AtomicUsize,
    clients: Mutex<ClientsState>,
    timer_started: AtomicBool,
    tls_config: Mutex<Option<TlsCertificateConfig>>,
}

impl ServerInner {
    fn limits_for(self: &Arc<Self>, client: &str) -> Option<Arc<RestClientLimits>> {
        let mut state = self.clients.lock();
        let now = (self.tick_ms)();
        if !state.map.contains_key(client) {
            let max_clients = self.max_clients.load(Ordering::SeqCst);
            if state.map.len() >= max_clients && client != LOOPBACK_CLIENT {
                if now >= state.next_full_table_scan_ms {
                    state.next_full_table_scan_ms = now + FULL_TABLE_SCAN_EVERY_MS;
                    let idle: Vec<String> = state
                        .map
                        .iter()
                        .filter(|(_, limits)| now - limits.last_request_ms() >= IDLE_CLIENT_MS)
                        .map(|(key, _)| key.clone())
                        .collect();
                    for key in idle {
                        if let Some(limits) = state.map.remove(&key) {
                            limits.dispose();
                        }
                    }
                }
                if state.map.len() >= max_clients {
                    return None;
                }
            }
            let limits = Arc::new((self.new_client_limits)());
            state.map.insert(client.to_string(), limits);
        }
        let limits = state.map.get(client).cloned()?;
        limits.set_last_request_ms(now);
        drop(state);
        if let Some(every) = self.refill_every {
            if !self.timer_started.swap(true, Ordering::SeqCst) {
                let weak: Weak<ServerInner> = Arc::downgrade(self);
                let _ = std::thread::Builder::new()
                    .name("OpenNetLimit.RestRefill".to_string())
                    .spawn(move || loop {
                        std::thread::sleep(every);
                        let Some(inner) = weak.upgrade() else { break };
                        inner.refill_all();
                    });
            }
        }
        Some(limits)
    }

    fn refill_all(&self) {
        let clients: Vec<Arc<RestClientLimits>>;
        {
            let mut state = self.clients.lock();
            let now = (self.tick_ms)();
            if now - state.last_prune_ms >= PRUNE_EVERY_MS {
                state.last_prune_ms = now;
                let idle: Vec<String> = state
                    .map
                    .iter()
                    .filter(|(_, limits)| now - limits.last_request_ms() >= IDLE_CLIENT_MS)
                    .map(|(key, _)| key.clone())
                    .collect();
                for key in idle {
                    if let Some(limits) = state.map.remove(&key) {
                        limits.dispose();
                    }
                }
            }
            clients = state.map.values().cloned().collect();
        }
        for limits in clients {
            limits.refill_requests();
        }
    }

    fn handle_request<F>(
        self: &Arc<Self>,
        client: &str,
        head: RestApiRequest,
        read_body: F,
    ) -> Result<RestApiResponse, BodyReadError>
    where
        F: FnOnce() -> Result<String, BodyReadError>,
    {
        let Some(limits) = self.limits_for(client) else {
            return Ok(RestApiResponse::error(
                429,
                "too many clients right now, try again in a minute",
            )
            .with_retry_after(60));
        };
        let refused = self.router.authorize(&head);
        let has_key = head
            .api_key
            .as_deref()
            .is_some_and(|key| !key.trim().is_empty());
        if has_key {
            let allowed = match &refused {
                Some(response) if response.status_code == 401 => limits.try_spend_wrong_key(),
                _ => limits.can_try_a_key(),
            };
            if !allowed {
                let seconds = (limits.until_next_try().as_secs_f64().ceil() as u32).max(1);
                return Ok(RestApiResponse::error(
                    429,
                    format!("too many wrong api keys, try again in {seconds} seconds"),
                )
                .with_retry_after(seconds));
            }
        }

        let Some(_turn) = limits.wait_turn() else {
            return Ok(RestApiResponse::error(
                429,
                "too many requests waiting, wait for some to finish",
            )
            .with_retry_after(1));
        };
        if let Some(refused) = refused {
            return Ok(refused);
        }
        let Some(_handler) = limits.wait_for_handler() else {
            return Ok(RestApiResponse::error(
                429,
                "too many requests at once, wait for some to finish",
            )
            .with_retry_after(1));
        };

        let body = if RestApiRouter::carries_body(&head.method) {
            read_body()?
        } else {
            String::new()
        };
        let request = RestApiRequest { body, ..head };
        let router = &self.router;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| router.handle(request)));
        match result {
            Ok(response) => Ok(response),
            Err(_) => Ok(RestApiResponse::error(500, "internal server error")),
        }
    }
}

/// REST API HTTP server. Cheap to wrap in `Arc`; `handle_request` can be driven directly in
/// tests with a manual clock (`with_clock`), and `start` runs the loopback listeners.
pub struct RestApiServer {
    inner: Arc<ServerInner>,
}

impl RestApiServer {
    /// Production server on the real monotonic clock with a 100 ms refill timer.
    pub fn new(router: Arc<RestApiRouter>, options: RestApiOptions) -> Self {
        let tick: TickFn = Arc::new(onl_engine::clock::monotonic_ms);
        Self::with_clock(
            router,
            options,
            Arc::new(RestClientLimits::new),
            tick,
            Some(Duration::from_millis(REFILL_PERIOD_MS as u64)),
        )
    }

    /// Injectable-clock constructor matching the C# internal test constructor.
    pub fn with_clock(
        router: Arc<RestApiRouter>,
        options: RestApiOptions,
        new_client_limits: NewLimitsFn,
        tick_ms: TickFn,
        refill_every: Option<Duration>,
    ) -> Self {
        let now = tick_ms();
        Self {
            inner: Arc::new(ServerInner {
                router,
                options,
                new_client_limits,
                tick_ms,
                refill_every,
                max_clients: AtomicUsize::new(4096),
                clients: Mutex::new(ClientsState {
                    map: HashMap::new(),
                    last_prune_ms: now,
                    next_full_table_scan_ms: i64::MIN,
                }),
                timer_started: AtomicBool::new(false),
                tls_config: Mutex::new(None),
            }),
        }
    }

    /// Uses this certificate configuration for `https://` prefixes instead of reading
    /// `OPENNETLIMIT_TLS_CERT_PEM` / `OPENNETLIMIT_TLS_KEY_PEM` / `OPENNETLIMIT_TLS_THUMBPRINT`.
    pub fn with_tls_config(self, config: TlsCertificateConfig) -> Self {
        *self.inner.tls_config.lock() = Some(config);
        self
    }

    pub fn with_max_clients(self, max_clients: usize) -> Self {
        self.inner.max_clients.store(max_clients, Ordering::SeqCst);
        self
    }

    pub fn max_clients(&self) -> usize {
        self.inner.max_clients.load(Ordering::SeqCst)
    }

    pub fn options(&self) -> &RestApiOptions {
        &self.inner.options
    }

    pub fn router(&self) -> &Arc<RestApiRouter> {
        &self.inner.router
    }

    /// Refills every client's request bucket and forgets clients quiet for ten minutes.
    pub fn refill_all(&self) {
        self.inner.refill_all();
    }

    /// Answers one request for `client` within its limits. The body is read only for a change,
    /// after the key was checked and the request got its turn and handler.
    pub fn handle_request<F>(
        &self,
        client: &str,
        head: RestApiRequest,
        read_body: F,
    ) -> Result<RestApiResponse, BodyReadError>
    where
        F: FnOnce() -> Result<String, BodyReadError>,
    {
        self.inner.handle_request(client, head, read_body)
    }

    /// Binds every supported listener prefix and starts accepting connections.
    pub fn start(self: &Arc<Self>) -> Result<RestApiServerHandle, ServerStartError> {
        let options = self.inner.options.clone();
        if !options.enabled() {
            return Ok(RestApiServerHandle::empty());
        }
        if let Some(warning) = Self::environment_key_warning(&options) {
            eprintln!("{warning}");
        }
        if options.remote_enabled() {
            eprintln!("Remote REST API is enabled; requests must include X-OpenNetLimit-Key");
        }
        if let Some(warning) = Self::plain_http_warning(options.urls()) {
            eprintln!("{warning}");
        }

        let mut specs = Vec::new();
        for url in options.urls() {
            specs.push((url.clone(), listener_spec(url)?));
        }

        // Upstream's HttpListener.Start() fails the whole listener when a prefix cannot be
        // served, for example an https prefix without a certificate bound to its port.
        let tls = match specs.iter().find(|(_, spec)| spec.tls) {
            None => None,
            Some((url, _)) => {
                let configured = self.inner.tls_config.lock().clone();
                let config = match configured {
                    Some(config) => Some(config),
                    None => rest_tls::tls_config_from_env()
                        .map_err(|e| ServerStartError::Tls {
                            url: url.clone(),
                            reason: e.to_string(),
                        })?,
                };
                let config = config.ok_or_else(|| ServerStartError::Tls {
                    url: url.clone(),
                    reason: rest_tls::missing_certificate_message(),
                })?;
                let context = TlsContext::from_config(&config).map_err(|e| {
                    ServerStartError::Tls {
                        url: url.clone(),
                        reason: e.to_string(),
                    }
                })?;
                Some(Arc::new(context))
            }
        };

        let mut bound = Vec::new();
        for (url, spec) in &specs {
            let listener = TcpListener::bind(spec.addr).map_err(|source| ServerStartError::Bind {
                url: url.clone(),
                source,
            })?;
            listener
                .set_nonblocking(true)
                .map_err(|source| ServerStartError::Bind {
                    url: url.clone(),
                    source,
                })?;
            bound.push((listener, spec.tls));
        }

        let shutdown = Arc::new(AtomicBool::new(false));
        let mut addresses = Vec::new();
        let mut urls = Vec::new();
        let mut threads = Vec::new();
        for (listener, is_tls) in bound {
            let local = listener
                .local_addr()
                .unwrap_or_else(|_| SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
            addresses.push(local);
            let scheme = if is_tls { "https" } else { "http" };
            urls.push(format!("{scheme}://{local}/"));
            let inner = self.inner.clone();
            let shut = shutdown.clone();
            let listener_tls = if is_tls { tls.clone() } else { None };
            let handle = std::thread::Builder::new()
                .name("OpenNetLimit.RestApi".to_string())
                .spawn(move || accept_loop(inner, listener, shut, listener_tls))
                .expect("spawn REST API listener thread");
            threads.push(handle);
        }
        eprintln!("REST API listening on {}", urls.join(", "));
        Ok(RestApiServerHandle {
            shutdown,
            threads: Mutex::new(Some(threads)),
            addresses,
            urls,
        })
    }

    /// Who a request counts against: all loopback addresses are one client, IPv4 is per
    /// address, IPv6 is per /64.
    pub fn client_key(address: Option<IpAddr>) -> String {
        let Some(address) = address else {
            return "unknown".to_string();
        };
        match address {
            IpAddr::V4(v4) => {
                if v4.is_loopback() {
                    LOOPBACK_CLIENT.to_string()
                } else {
                    v4.to_string()
                }
            }
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    if v4.is_loopback() {
                        LOOPBACK_CLIENT.to_string()
                    } else {
                        v4.to_string()
                    }
                } else if v6.is_loopback() {
                    LOOPBACK_CLIENT.to_string()
                } else {
                    let s = v6.segments();
                    let prefix = Ipv6Addr::from([s[0], s[1], s[2], s[3], 0, 0, 0, 0]);
                    format!("{prefix}/64")
                }
            }
        }
    }

    pub fn is_loopback(address: Option<IpAddr>) -> bool {
        let Some(address) = address else {
            return false;
        };
        match address {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(|v4| v4.is_loopback())
                .unwrap_or_else(|| v6.is_loopback()),
        }
    }

    /// The answer to a request for another host: 421 Misdirected Request, with no body.
    pub fn misdirected() -> RestApiResponse {
        RestApiResponse::new(421, "", "")
    }

    const LOOPBACK_NAMES: [&'static str; 3] = ["127.0.0.1", "localhost", "[::1]"];

    /// Whether a request names this API in its Host, and in its Origin when it sends one.
    /// Windows hands the API every request that reaches its address whatever the Host says, and
    /// loopback reads need no key, so a web page whose name was pointed at 127.0.0.1 could read
    /// them all. The names are the loopback ones and the host of each prefix, with that prefix's
    /// port. Through a wildcard prefix (`+` or `*`) a request from another PC may name the PC any
    /// way, since every such request needs the key.
    pub fn names_this_api(
        urls: &[String],
        host: Option<&str>,
        origin: Option<&str>,
        is_loopback: bool,
    ) -> bool {
        let Some(host) = host.map(str::trim).filter(|h| !h.is_empty()) else {
            return false;
        };
        let mut hosts: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut origins: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut zero_port_bases: std::collections::HashSet<String> = std::collections::HashSet::new();
        for url in urls {
            let named = url
                .replace("://+:", "://localhost:")
                .replace("://*:", "://localhost:");
            let wildcard = named != *url;
            let Ok(uri) = ParsedUrl::parse(&named) else {
                continue;
            };
            let default_port = if uri.scheme == "https" { 443 } else { 80 };
            let is_default = uri.port == default_port;
            let uri_host = if uri.host.contains(':') && !uri.host.starts_with('[') {
                format!("[{}]", uri.host)
            } else {
                uri.host.clone()
            };
            let mut names: Vec<String> = Self::LOOPBACK_NAMES.iter().map(|s| s.to_string()).collect();
            if !wildcard {
                names.push(uri_host);
            }
            let mut authorities: Vec<String> = Vec::new();
            for name in &names {
                if uri.port == 0 {
                    zero_port_bases.insert(name.to_ascii_lowercase());
                    authorities.push(name.clone());
                    origins.insert(format!("{}://{}", uri.scheme, name));
                }
                authorities.push(format!("{name}:{}", uri.port));
                if is_default {
                    authorities.push(name.clone());
                }
            }
            if wildcard && !is_loopback {
                authorities.push(host.to_string());
                if uri.port == 0 {
                    zero_port_bases.insert(host.to_ascii_lowercase());
                }
            }
            for authority in authorities {
                hosts.insert(authority.clone());
                origins.insert(format!("{}://{authority}", uri.scheme));
            }
        }
        let host_matches = hosts.contains(host)
            || host
                .rsplit_once(':')
                .filter(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
                .is_some_and(|(base, _)| zero_port_bases.contains(&base.to_ascii_lowercase()));
        let origin_ok = match origin {
            None => true,
            Some(origin) => {
                origins.contains(origin)
                    || origin
                        .split_once("://")
                        .is_some_and(|(scheme, authority)| {
                            let scheme_ok = scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https");
                            if !scheme_ok {
                                return false;
                            }
                            if origins.contains(&format!("{scheme}://{authority}")) {
                                return true;
                            }
                            authority
                                .rsplit_once(':')
                                .filter(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
                                .is_some_and(|(base, _)| {
                                    zero_port_bases.contains(&base.to_ascii_lowercase())
                                        && origins.iter().any(|o| {
                                            o.eq_ignore_ascii_case(&format!("{scheme}://{base}"))
                                        })
                                })
                        })
            }
        };
        host_matches && origin_ok
    }

    /// Plain HTTP listeners beyond loopback send the key and replies in clear text.
    pub fn plain_http_warning(urls: &[String]) -> Option<String> {
        let plain: Vec<&String> = urls
            .iter()
            .filter(|url| {
                url.len() >= 7
                    && url[..7].eq_ignore_ascii_case("http://")
                    && !RestApiOptions::is_loopback_prefix(url)
            })
            .collect();
        if plain.is_empty() {
            return None;
        }
        let list = plain
            .iter()
            .map(|u| u.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        Some(format!(
            "The REST API listens on plain http beyond this PC ({list}), so the API key and every reply cross the network unencrypted. Use an https:// prefix with a certificate bound through netsh, or keep the API on this PC alone and reach it through an SSH tunnel. docs/automation-api.md shows both."
        ))
    }

    /// Warns when OPENNETLIMIT_API_KEY sits in the service's environment, readable by every
    /// local user.
    pub fn environment_key_warning(options: &RestApiOptions) -> Option<String> {
        if options.environment_api_key().is_none() {
            return None;
        }
        if options.key_from_environment() {
            Some(
                "The REST API key comes from OPENNETLIMIT_API_KEY in the service's Environment value (HKLM\\SYSTEM\\CurrentControlSet\\Services\\OpenNetLimit), which every local user can read, and the key makes changes that otherwise need an administrator. Run `onl api-key set` in an Administrator terminal to keep it where only the service can read it, then remove the variable and restart the service."
                    .to_string(),
            )
        } else {
            Some(
                "OPENNETLIMIT_API_KEY is still in the service's Environment value (HKLM\\SYSTEM\\CurrentControlSet\\Services\\OpenNetLimit), where every local user can read it. The service uses the key saved with `onl api-key set` and ignores this one, so remove the variable."
                    .to_string(),
            )
        }
    }
}

/// Handle for a running list of REST listeners. Dropping it stops the accept threads.
pub struct RestApiServerHandle {
    shutdown: Arc<AtomicBool>,
    threads: Mutex<Option<Vec<JoinHandle<()>>>>,
    addresses: Vec<SocketAddr>,
    urls: Vec<String>,
}

impl RestApiServerHandle {
    fn empty() -> Self {
        Self {
            shutdown: Arc::new(AtomicBool::new(true)),
            threads: Mutex::new(Some(Vec::new())),
            addresses: Vec::new(),
            urls: Vec::new(),
        }
    }

    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }

    /// The bound listener URLs (`http://host:port/` or `https://host:port/`), in the order the
    /// prefixes were configured.
    pub fn urls(&self) -> &[String] {
        &self.urls
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.addresses.first().copied()
    }

    pub fn stop(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let threads = self.threads.lock().take();
        if let Some(threads) = threads {
            for handle in threads {
                let _ = handle.join();
            }
        }
    }
}

impl Drop for RestApiServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// A listener prefix resolved to a bind address and whether it terminates TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ListenerSpec {
    addr: SocketAddr,
    tls: bool,
}

/// Resolves an `http://` or `https://` listener prefix to a bind address and transport.
/// `ParsedUrl` already applies the scheme's default port (80 or 443). Wildcard prefixes (`+`
/// or `*`) bind every IPv4 interface; `localhost` binds the IPv4 loopback address.
fn listener_spec(url: &str) -> Result<ListenerSpec, ServerStartError> {
    let parsed = ParsedUrl::parse(url).map_err(|e| ServerStartError::UnsupportedUrl {
        url: url.to_string(),
        reason: e.to_string(),
    })?;
    let tls = match parsed.scheme.as_str() {
        "http" => false,
        "https" => true,
        other => {
            return Err(ServerStartError::UnsupportedUrl {
                url: url.to_string(),
                reason: format!("unsupported scheme '{other}'"),
            })
        }
    };
    let ip: IpAddr = if parsed.host.eq_ignore_ascii_case("localhost") {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else if parsed.host == "+" || parsed.host == "*" {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        parsed.host.parse::<IpAddr>().map_err(|_| ServerStartError::UnsupportedUrl {
            url: url.to_string(),
            reason: format!("host '{}' cannot be bound by this listener", parsed.host),
        })?
    };
    Ok(ListenerSpec {
        addr: SocketAddr::new(ip, parsed.port),
        tls,
    })
}

fn accept_loop(
    inner: Arc<ServerInner>,
    listener: TcpListener,
    shutdown: Arc<AtomicBool>,
    tls: Option<Arc<TlsContext>>,
) {
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, peer)) => {
                if shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let inner = inner.clone();
                let shutdown = shutdown.clone();
                let tls = tls.clone();
                let _ = std::thread::Builder::new()
                    .name("OpenNetLimit.RestClient".to_string())
                    .spawn(move || handle_connection(inner, stream, Some(peer), shutdown, tls));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(ACCEPT_POLL);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                if shutdown.load(Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

#[derive(Debug)]
struct HttpHead {
    method: String,
    path: String,
    query_string: String,
    headers: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy)]
enum BodyKind {
    None,
    ContentLength(u64),
    Chunked,
}

enum HeadError {
    Timeout,
    TooLarge,
    Protocol(String),
    Io,
}

/// The socket operations the HTTP/1.1 handler needs beyond `Read + Write`, so plain TCP and
/// TLS streams share one request parser, body reader and response writer.
trait HttpStream: Read + Write {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()>;
    fn finish(&mut self);
}

impl HttpStream for TcpStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }

    fn finish(&mut self) {
        let _ = self.shutdown(std::net::Shutdown::Write);
    }
}

impl HttpStream for AcceptedTlsStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.set_socket_read_timeout(timeout)
    }

    fn finish(&mut self) {
        self.close();
    }
}

fn handle_connection(
    inner: Arc<ServerInner>,
    stream: TcpStream,
    peer: Option<SocketAddr>,
    shutdown: Arc<AtomicBool>,
    tls: Option<Arc<TlsContext>>,
) {
    // Accepted sockets can inherit the listener's non-blocking flag; the HTTP handler and the
    // blocking TLS handshake rely on timeouts on a blocking socket.
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(HEADER_WAIT));
    let _ = stream.set_write_timeout(Some(HEADER_WAIT));
    match tls {
        Some(tls) => match tls.accept(stream) {
            Ok(tls_stream) => handle_http_connection(inner, tls_stream, peer, shutdown),
            Err(_) => {}
        },
        None => handle_http_connection(inner, stream, peer, shutdown),
    }
}

fn handle_http_connection<S: HttpStream>(
    inner: Arc<ServerInner>,
    stream: S,
    peer: Option<SocketAddr>,
    shutdown: Arc<AtomicBool>,
) {
    let mut reader = BufReader::new(stream);
    let head = match read_http_head(&mut reader) {
        Ok(Some(head)) => head,
        Ok(None) | Err(HeadError::Timeout) | Err(HeadError::Io) => return,
        Err(HeadError::TooLarge) => {
            let response = RestApiResponse::error(400, "request headers too large");
            write_response(reader.get_mut(), &response);
            reader.get_mut().finish();
            return;
        }
        Err(HeadError::Protocol(message)) => {
            let _ = message;
            let response = RestApiResponse::error(400, "bad request");
            write_response(reader.get_mut(), &response);
            reader.get_mut().finish();
            return;
        }
    };

    let is_loopback = RestApiServer::is_loopback(peer.map(|p| p.ip()));
    if !RestApiServer::names_this_api(
        inner.options.urls(),
        header_value(&head.headers, "host"),
        header_value(&head.headers, "origin"),
        is_loopback,
    ) {
        write_response(reader.get_mut(), &RestApiServer::misdirected());
        reader.get_mut().finish();
        return;
    }
    let body_kind = body_kind_from_headers(&head.headers);
    let api_key = api_key_from_headers(&head.headers);
    let client = RestApiServer::client_key(peer.map(|p| p.ip()));
    let request = RestApiRequest::new(
        head.method,
        head.path,
        head.query_string,
        String::new(),
        is_loopback,
        api_key,
    )
    .with_headers(head.headers);

    let outcome = inner.handle_request(&client, request, || read_body(&mut reader, body_kind));
    if shutdown.load(Ordering::SeqCst) && outcome.is_err() {
        return;
    }
    let response = match outcome {
        Ok(response) => response,
        Err(BodyReadError::TooLarge) => RestApiResponse::error(413, "request body too large"),
        Err(BodyReadError::Timeout) => return,
        Err(BodyReadError::Io(_)) => RestApiResponse::error(500, "internal server error"),
    };
    write_response(reader.get_mut(), &response);
    reader.get_mut().finish();
}

fn read_http_head<S: Read>(reader: &mut BufReader<S>) -> Result<Option<HttpHead>, HeadError> {
    let mut raw = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => {
                if raw.is_empty() {
                    return Ok(None);
                }
                return Err(HeadError::Protocol("connection closed in headers".to_string()));
            }
            Ok(_) => {
                raw.push(byte[0]);
                if raw.ends_with(b"\r\n\r\n") || raw.ends_with(b"\n\n") {
                    break;
                }
                if raw.len() > MAX_HEADER_BYTES {
                    return Err(HeadError::TooLarge);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if is_read_timeout(&e) => return Err(HeadError::Timeout),
            Err(_) => return Err(HeadError::Io),
        }
    }
    let text = String::from_utf8_lossy(&raw);
    let mut lines = text
        .trim_end_matches(['\r', '\n'])
        .split('\n')
        .map(|line| line.trim_end_matches('\r'));
    let request_line = lines
        .next()
        .ok_or_else(|| HeadError::Protocol("missing request line".to_string()))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .filter(|m| !m.is_empty())
        .ok_or_else(|| HeadError::Protocol("missing method".to_string()))?
        .to_ascii_uppercase();
    let target = parts
        .next()
        .ok_or_else(|| HeadError::Protocol("missing target".to_string()))?;
    let version = parts.next().unwrap_or("HTTP/1.1");
    if !version.starts_with("HTTP/") {
        return Err(HeadError::Protocol("bad HTTP version".to_string()));
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim().to_string();
        if let Some(existing) = headers.iter_mut().find(|(k, _): &&mut (String, String)| *k == name) {
            existing.1.push_str(", ");
            existing.1.push_str(&value);
        } else {
            headers.push((name, value));
        }
    }

    // Accept origin-form ("/api/v1/status?x=1") and absolute-form ("http://host/path").
    let target_path = if target.len() > 7
        && (target[..7].eq_ignore_ascii_case("http://") || target[..8.min(target.len())].eq_ignore_ascii_case("https://"))
    {
        match target.find("://") {
            Some(scheme_end) => {
                let after = &target[scheme_end + 3..];
                match after.find('/') {
                    Some(pos) => &after[pos..],
                    None => "/",
                }
            }
            None => target,
        }
    } else {
        target
    };
    let (path, query_string) = match target_path.split_once('?') {
        Some((p, q)) => (
            if p.is_empty() { "/".to_string() } else { p.to_string() },
            format!("?{q}"),
        ),
        None => (
            if target_path.is_empty() {
                "/".to_string()
            } else {
                target_path.to_string()
            },
            String::new(),
        ),
    };
    Ok(Some(HttpHead {
        method,
        path,
        query_string,
        headers,
    }))
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn body_kind_from_headers(headers: &[(String, String)]) -> BodyKind {
    if header_value(headers, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        return BodyKind::Chunked;
    }
    if let Some(raw) = header_value(headers, "content-length") {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return BodyKind::None;
        }
        // Keep an oversized number as an oversized ContentLength so the 413 path answers it.
        return match trimmed.parse::<u64>() {
            Ok(len) => BodyKind::ContentLength(len),
            Err(_) => BodyKind::ContentLength(u64::MAX),
        };
    }
    BodyKind::None
}

fn api_key_from_headers(headers: &[(String, String)]) -> Option<String> {
    if let Some(header) = header_value(headers, "x-opennetlimit-key") {
        if !header.trim().is_empty() {
            return Some(header.to_string());
        }
    }
    if let Some(auth) = header_value(headers, "authorization") {
        if auth.len() >= 7 && auth[..7].eq_ignore_ascii_case("Bearer ") {
            return Some(auth[7..].to_string());
        }
    }
    None
}

fn is_read_timeout(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    )
}

fn map_body_io(e: std::io::Error) -> BodyReadError {
    if is_read_timeout(&e) {
        BodyReadError::Timeout
    } else {
        BodyReadError::Io(e.to_string())
    }
}

fn read_body<S: HttpStream>(
    reader: &mut BufReader<S>,
    kind: BodyKind,
) -> Result<String, BodyReadError> {
    match kind {
        BodyKind::None => Ok(String::new()),
        BodyKind::ContentLength(len) => {
            if len > MAX_BODY_BYTES as u64 {
                return Err(BodyReadError::TooLarge);
            }
            let mut buf = vec![0u8; len as usize];
            let _ = reader.get_ref().set_read_timeout(Some(BODY_READ_TIMEOUT));
            reader.read_exact(&mut buf).map_err(map_body_io)?;
            Ok(String::from_utf8_lossy(&buf).into_owned())
        }
        BodyKind::Chunked => {
            let _ = reader.get_ref().set_read_timeout(Some(BODY_READ_TIMEOUT));
            let mut out = Vec::new();
            loop {
                let line = read_body_line(reader)?;
                let text = String::from_utf8_lossy(&line);
                let size_text = text.split(';').next().unwrap_or("").trim();
                let size = usize::from_str_radix(size_text, 16)
                    .map_err(|_| BodyReadError::Io("invalid chunk size".to_string()))?;
                if size == 0 {
                    loop {
                        let trailer = read_body_line(reader)?;
                        if trailer.is_empty() {
                            break;
                        }
                    }
                    break;
                }
                if out.len() + size > MAX_BODY_BYTES {
                    return Err(BodyReadError::TooLarge);
                }
                let mut chunk = vec![0u8; size];
                reader.read_exact(&mut chunk).map_err(map_body_io)?;
                let mut terminator = [0u8; 2];
                reader.read_exact(&mut terminator).map_err(map_body_io)?;
                if &terminator != b"\r\n" {
                    return Err(BodyReadError::Io("invalid chunk terminator".to_string()));
                }
                out.extend_from_slice(&chunk);
            }
            Ok(String::from_utf8_lossy(&out).into_owned())
        }
    }
}

fn read_body_line<S: Read>(reader: &mut BufReader<S>) -> Result<Vec<u8>, BodyReadError> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => {
                return Err(BodyReadError::Io(
                    "connection closed in request body".to_string(),
                ))
            }
            Ok(_) => {
                if byte[0] == b'\n' {
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    return Ok(line);
                }
                if line.len() > 1024 {
                    return Err(BodyReadError::Io("chunk line too long".to_string()));
                }
                line.push(byte[0]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(map_body_io(e)),
        }
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        421 => "Misdirected Request",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "OK",
    }
}

fn write_response<W: Write + ?Sized>(stream: &mut W, response: &RestApiResponse) {
    let body = response.body.as_bytes();
    let mut head = String::with_capacity(160);
    head.push_str(&format!(
        "HTTP/1.1 {} {}\r\n",
        response.status_code,
        reason_phrase(response.status_code)
    ));
    head.push_str(&format!("Content-Type: {}\r\n", response.content_type));
    head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    if let Some(retry) = response.retry_after_seconds {
        head.push_str(&format!("Retry-After: {retry}\r\n"));
    }
    for (name, value) in &response.extra_headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("Connection: close\r\n\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listener_spec_parses_http_and_https_prefixes() {
        let http = listener_spec("http://127.0.0.1:47719/").unwrap();
        assert_eq!(http.addr, SocketAddr::from(([127, 0, 0, 1], 47719)));
        assert!(!http.tls);

        let https = listener_spec("https://127.0.0.1:47720/").unwrap();
        assert_eq!(https.addr, SocketAddr::from(([127, 0, 0, 1], 47720)));
        assert!(https.tls);

        let https_localhost = listener_spec("https://localhost:8443/").unwrap();
        assert_eq!(
            https_localhost.addr,
            SocketAddr::from(([127, 0, 0, 1], 8443))
        );
        assert!(https_localhost.tls);
    }

    #[test]
    fn listener_spec_uses_default_ports_for_http_and_https() {
        assert_eq!(listener_spec("http://127.0.0.1/").unwrap().addr.port(), 80);
        let https = listener_spec("https://127.0.0.1/").unwrap();
        assert_eq!(https.addr.port(), 443);
        assert!(https.tls);
    }

    #[test]
    fn listener_spec_binds_wildcards_and_ipv6() {
        let wildcard = listener_spec("https://+:47720/").unwrap();
        assert_eq!(wildcard.addr, SocketAddr::from(([0, 0, 0, 0], 47720)));
        assert!(wildcard.tls);
        let star = listener_spec("http://*:47719/").unwrap();
        assert_eq!(star.addr, SocketAddr::from(([0, 0, 0, 0], 47719)));
        assert!(!star.tls);
        let v6 = listener_spec("https://[::1]:47720/").unwrap();
        assert_eq!(v6.addr, SocketAddr::from((Ipv6Addr::LOCALHOST, 47720)));
        assert!(v6.tls);
    }

    #[test]
    fn listener_spec_rejects_hosts_that_are_not_addresses() {
        let err = listener_spec("https://my-pc.example:47720/").unwrap_err();
        assert!(
            matches!(err, ServerStartError::UnsupportedUrl { .. }),
            "{err}"
        );
    }
}
