//! Minimal blocking HTTP/1.1 client used by webhook plugins, GeoIP and VirusTotal lookups.
//!
//! It never uses a proxy and never follows redirects, resolves the host once, optionally
//! validates every resolved address (plugins block loopback/private/link-local targets and
//! connect to the exact address that was checked, preventing DNS rebinding), and speaks TLS
//! through Windows SChannel (`native-tls`) so HTTPS endpoints work without an OpenSSL build.

use native_tls::{HandshakeError, TlsConnector};
use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub timeout: Duration,
}

impl HttpRequest {
    pub fn new(method: impl Into<String>, url: impl Into<String>, timeout: Duration) -> Self {
        Self {
            method: method.into(),
            url: url.into(),
            headers: Vec::new(),
            body: None,
            timeout,
        }
    }

    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = Some(body.into());
        self
    }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn text_lossy(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
    Timeout,
    Resolve(String),
    DisallowedAddress(String),
    Connect(String),
    Tls(String),
    Protocol(String),
    Io(String),
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpError::Timeout => write!(f, "the request didn't answer in time"),
            HttpError::Resolve(m) => write!(f, "{m}"),
            HttpError::DisallowedAddress(m) => write!(f, "{m}"),
            HttpError::Connect(m) => write!(f, "failed to connect: {m}"),
            HttpError::Tls(m) => write!(f, "TLS error: {m}"),
            HttpError::Protocol(m) => write!(f, "HTTP protocol error: {m}"),
            HttpError::Io(m) => write!(f, "I/O error: {m}"),
        }
    }
}

impl std::error::Error for HttpError {}

pub trait HttpTransport: Send + Sync {
    fn send(&self, request: &HttpRequest) -> Result<HttpResponse, HttpError>;
}

pub type ResolverFn = Arc<dyn Fn(&str) -> Result<Vec<IpAddr>, String> + Send + Sync>;
/// Returns true when the resolved address may be connected to.
pub type AddressPolicyFn = Arc<dyn Fn(&IpAddr) -> bool + Send + Sync>;

/// Resolves a host with the OS resolver, returning its addresses in order.
pub fn default_resolve(host: &str) -> Result<Vec<IpAddr>, String> {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    match (trimmed, 0u16).to_socket_addrs() {
        Ok(addrs) => {
            let mut out = Vec::new();
            for addr in addrs {
                let ip = addr.ip();
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
            Ok(out)
        }
        Err(e) => Err(e.to_string()),
    }
}

pub struct SimpleHttpClient {
    resolver: ResolverFn,
    address_policy: Option<AddressPolicyFn>,
}

impl Default for SimpleHttpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl SimpleHttpClient {
    pub fn new() -> Self {
        Self {
            resolver: Arc::new(default_resolve),
            address_policy: None,
        }
    }

    pub fn with_resolver(mut self, resolver: ResolverFn) -> Self {
        self.resolver = resolver;
        self
    }

    pub fn with_address_policy(mut self, policy: AddressPolicyFn) -> Self {
        self.address_policy = Some(policy);
        self
    }

    /// Opens a plain or TLS connection for streaming work such as the speed test. The caller
    /// writes the HTTP request and reads the reply from the returned connection.
    pub(crate) fn open_connection(
        &self,
        url: &str,
        timeout: Duration,
    ) -> Result<(Conn, ParsedUrl), HttpError> {
        let parsed = ParsedUrl::parse(url)?;
        let deadline = Instant::now() + timeout;
        let stream = self.connect_checked(&parsed.host, parsed.port, deadline)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(HttpError::Timeout);
        }
        let read_timeout = remaining.max(Duration::from_millis(1));
        let _ = stream.set_read_timeout(Some(read_timeout));
        let _ = stream.set_write_timeout(Some(read_timeout));
        let conn = if parsed.scheme == "https" {
            let connector = TlsConnector::builder()
                .build()
                .map_err(|e| HttpError::Tls(e.to_string()))?;
            match connector.connect(&parsed.host, stream) {
                Ok(tls) => Conn::Tls(tls),
                Err(HandshakeError::Failure(e)) => return Err(HttpError::Tls(e.to_string())),
                Err(HandshakeError::WouldBlock(_)) => return Err(HttpError::Timeout),
            }
        } else {
            Conn::Plain(stream)
        };
        Ok((conn, parsed))
    }

    /// Resolves `host`, validates every address with the policy, and returns the checked
    /// addresses. Exposed so plugin tests can exercise the DNS-rebinding guard directly.
    pub fn resolve_checked(&self, host: &str) -> Result<Vec<IpAddr>, HttpError> {
        let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
        let literal = trimmed.parse::<IpAddr>().ok();
        let addresses = match literal {
            Some(ip) => vec![ip],
            None => match (self.resolver)(trimmed) {
                Ok(list) => list,
                Err(e) => return Err(HttpError::Resolve(e)),
            },
        };
        if addresses.is_empty() {
            return Err(HttpError::Resolve(format!(
                "host '{host}' did not resolve to any address"
            )));
        }
        if let Some(policy) = &self.address_policy {
            for ip in &addresses {
                if !policy(ip) {
                    return Err(HttpError::DisallowedAddress(format!(
                        "host '{host}' resolved to disallowed address '{ip}'"
                    )));
                }
            }
        }
        Ok(addresses)
    }

    fn connect_checked(&self, host: &str, port: u16, deadline: Instant) -> Result<TcpStream, HttpError> {
        let addresses = self.resolve_checked(host)?;
        let mut last_error: Option<std::io::Error> = None;
        for ip in addresses {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(HttpError::Timeout);
            }
            match TcpStream::connect_timeout(&SocketAddr::new(ip, port), remaining) {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Err(e) => last_error = Some(e),
            }
        }
        match last_error {
            Some(e) if e.kind() == std::io::ErrorKind::TimedOut || e.kind() == std::io::ErrorKind::WouldBlock => {
                Err(HttpError::Timeout)
            }
            Some(e) => Err(HttpError::Connect(e.to_string())),
            None => Err(HttpError::Connect("no address to connect to".to_string())),
        }
    }
}

pub(crate) enum Conn {
    Plain(TcpStream),
    Tls(native_tls::TlsStream<TcpStream>),
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Conn::Plain(s) => s.read(buf),
            Conn::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Conn::Plain(s) => s.write(buf),
            Conn::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Conn::Plain(s) => s.flush(),
            Conn::Tls(s) => s.flush(),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub host_header: String,
    pub target: String,
}

impl ParsedUrl {
    pub fn parse(url: &str) -> Result<Self, HttpError> {
        let url = url.trim();
        let Some((scheme_raw, rest)) = url.split_once("://") else {
            return Err(HttpError::Protocol(format!("invalid URL '{url}'")));
        };
        let scheme = scheme_raw.to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return Err(HttpError::Protocol(format!(
                "unsupported URL scheme '{scheme}'"
            )));
        }
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        let mut remainder = &rest[authority_end..];
        if authority.is_empty() || authority.contains('@') {
            return Err(HttpError::Protocol(format!("invalid URL '{url}'")));
        }
        if authority.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(HttpError::Protocol(format!("invalid URL '{url}'")));
        }

        let (host, port, explicit_port) = if let Some(after_bracket) = authority.strip_prefix('[') {
            let Some(close) = after_bracket.find(']') else {
                return Err(HttpError::Protocol(format!("invalid URL '{url}'")));
            };
            let host = after_bracket[..close].to_string();
            let tail = &after_bracket[close + 1..];
            let port = if tail.is_empty() {
                None
            } else if let Some(p) = tail.strip_prefix(':') {
                Some(p.parse::<u16>().map_err(|_| HttpError::Protocol(format!("invalid port in URL '{url}'")))?)
            } else {
                return Err(HttpError::Protocol(format!("invalid URL '{url}'")));
            };
            (host, port, port.is_some())
        } else {
            let colon_count = authority.matches(':').count();
            if colon_count > 1 {
                return Err(HttpError::Protocol(format!("invalid URL '{url}'")));
            }
            match authority.rsplit_once(':') {
                Some((host, p)) => {
                    let port = p
                        .parse::<u16>()
                        .map_err(|_| HttpError::Protocol(format!("invalid port in URL '{url}'")))?;
                    (host.to_string(), Some(port), true)
                }
                None => (authority.to_string(), None, false),
            }
        };
        if host.is_empty() {
            return Err(HttpError::Protocol(format!("invalid URL '{url}'")));
        }
        let default_port = if scheme == "https" { 443 } else { 80 };
        let port = port.unwrap_or(default_port);
        let bracketed_host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let host_header = if explicit_port && port != default_port {
            format!("{bracketed_host}:{port}")
        } else if explicit_port && port == default_port {
            format!("{bracketed_host}:{port}")
        } else {
            bracketed_host
        };

        if let Some(hash) = remainder.find('#') {
            remainder = &remainder[..hash];
        }
        let target = if remainder.is_empty() {
            "/".to_string()
        } else if remainder.starts_with('?') {
            format!("/{remainder}")
        } else {
            remainder.to_string()
        };
        Ok(Self {
            scheme,
            host,
            port,
            host_header,
            target,
        })
    }
}

impl HttpTransport for SimpleHttpClient {
    fn send(&self, request: &HttpRequest) -> Result<HttpResponse, HttpError> {
        let parsed = ParsedUrl::parse(&request.url)?;
        let deadline = Instant::now() + request.timeout;
        let stream = self.connect_checked(&parsed.host, parsed.port, deadline)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(HttpError::Timeout);
        }
        let read_timeout = remaining.max(Duration::from_millis(1));
        let _ = stream.set_read_timeout(Some(read_timeout));
        let _ = stream.set_write_timeout(Some(read_timeout));

        let mut conn = if parsed.scheme == "https" {
            let connector = TlsConnector::builder()
                .build()
                .map_err(|e| HttpError::Tls(e.to_string()))?;
            match connector.connect(&parsed.host, stream) {
                Ok(tls) => Conn::Tls(tls),
                Err(HandshakeError::Failure(e)) => return Err(HttpError::Tls(e.to_string())),
                Err(HandshakeError::WouldBlock(_)) => return Err(HttpError::Timeout),
            }
        } else {
            Conn::Plain(stream)
        };

        let mut wire = Vec::with_capacity(512 + request.body.as_ref().map_or(0, Vec::len));
        wire.extend_from_slice(
            format!(
                "{} {} HTTP/1.1\r\n",
                request.method.to_ascii_uppercase(),
                parsed.target
            )
            .as_bytes(),
        );
        let has_header = |name: &str| {
            request
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case(name))
        };
        if !has_header("host") {
            wire.extend_from_slice(format!("Host: {}\r\n", parsed.host_header).as_bytes());
        }
        if !has_header("user-agent") {
            wire.extend_from_slice(b"User-Agent: OpenNetLimit-RS/1.3.1\r\n");
        }
        if !has_header("connection") {
            wire.extend_from_slice(b"Connection: close\r\n");
        }
        if !has_header("accept") {
            wire.extend_from_slice(b"Accept: */*\r\n");
        }
        if let Some(body) = &request.body {
            if !has_header("content-length") {
                wire.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
            }
        }
        for (name, value) in &request.headers {
            if name.chars().any(|c| c == '\r' || c == '\n' || c == ':')
                || value.chars().any(|c| c == '\r' || c == '\n')
            {
                return Err(HttpError::Protocol("invalid header".to_string()));
            }
            wire.extend_from_slice(name.as_bytes());
            wire.extend_from_slice(b": ");
            wire.extend_from_slice(value.as_bytes());
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"\r\n");
        if let Some(body) = &request.body {
            wire.extend_from_slice(body);
        }

        match conn.write_all(&wire) {
            Ok(()) => {}
            Err(e) if is_timeout(&e) => return Err(HttpError::Timeout),
            Err(e) => return Err(HttpError::Io(e.to_string())),
        }
        match conn.flush() {
            Ok(()) => {}
            Err(e) if is_timeout(&e) => return Err(HttpError::Timeout),
            Err(e) => return Err(HttpError::Io(e.to_string())),
        }

        let response = read_response(&mut conn, deadline)?;
        Ok(response)
    }
}

const MAX_HEADER_BYTES: usize = 256 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;

fn is_timeout(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    )
}

fn map_io(e: std::io::Error) -> HttpError {
    if is_timeout(&e) {
        HttpError::Timeout
    } else {
        HttpError::Io(e.to_string())
    }
}

struct ResponseReader<'a, R: Read> {
    stream: &'a mut R,
    buf: Vec<u8>,
    start: usize,
    eof: bool,
    _deadline: Instant,
}

impl<'a, R: Read> ResponseReader<'a, R> {
    fn new(stream: &'a mut R, deadline: Instant) -> Self {
        Self {
            stream,
            buf: Vec::with_capacity(4096),
            start: 0,
            eof: false,
            _deadline: deadline,
        }
    }

    fn available(&self) -> &[u8] {
        &self.buf[self.start..]
    }

    fn consume(&mut self, n: usize) {
        self.start += n;
        if self.start == self.buf.len() {
            self.buf.clear();
            self.start = 0;
        } else if self.start > 8192 {
            self.buf.drain(..self.start);
            self.start = 0;
        }
    }

    fn fill(&mut self) -> Result<(), HttpError> {
        if self.eof {
            return Ok(());
        }
        let mut temp = [0u8; 8192];
        match self.stream.read(&mut temp) {
            Ok(0) => self.eof = true,
            Ok(n) => self.buf.extend_from_slice(&temp[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => return self.fill(),
            Err(e) => return Err(map_io(e)),
        }
        Ok(())
    }

    fn read_line(&mut self, limit: usize) -> Result<Option<Vec<u8>>, HttpError> {
        let mut scanned = 0usize;
        loop {
            let avail = self.available();
            if let Some(pos) = find_crlf(&avail[scanned..]) {
                let idx = scanned + pos;
                let line = avail[..idx].to_vec();
                self.consume(idx + 2);
                return Ok(Some(line));
            }
            scanned = avail.len();
            if scanned > limit {
                return Err(HttpError::Protocol("response line too long".to_string()));
            }
            if self.eof {
                if self.available().is_empty() {
                    return Ok(None);
                }
                let line = self.available().to_vec();
                let len = line.len();
                self.consume(len);
                return Ok(Some(line));
            }
            self.fill()?;
        }
    }

    fn read_exact_n(&mut self, n: usize) -> Result<Vec<u8>, HttpError> {
        if n > MAX_BODY_BYTES {
            return Err(HttpError::Protocol("response body too large".to_string()));
        }
        while self.available().len() < n && !self.eof {
            self.fill()?;
        }
        if self.available().len() < n {
            return Err(HttpError::Protocol(
                "connection closed before the response body finished".to_string(),
            ));
        }
        let out = self.available()[..n].to_vec();
        self.consume(n);
        Ok(out)
    }

    fn read_to_end(&mut self) -> Result<Vec<u8>, HttpError> {
        let mut out = Vec::new();
        loop {
            let avail_len = self.available().len();
            if avail_len > 0 {
                if out.len() + avail_len > MAX_BODY_BYTES {
                    return Err(HttpError::Protocol("response body too large".to_string()));
                }
                out.extend_from_slice(self.available());
                self.consume(avail_len);
            }
            if self.eof {
                return Ok(out);
            }
            if let Err(e) = self.fill() {
                // A peer that closes the connection without a clean FIN can reset while we
                // read a close-delimited body; treat that as the end of the body.
                if matches!(e, HttpError::Io(_)) && !out.is_empty() {
                    return Ok(out);
                }
                return Err(e);
            }
        }
    }
}

fn find_crlf(haystack: &[u8]) -> Option<usize> {
    haystack.windows(2).position(|w| w == b"\r\n")
}

fn read_response<R: Read>(stream: &mut R, deadline: Instant) -> Result<HttpResponse, HttpError> {
    let mut reader = ResponseReader::new(stream, deadline);
    let status_line = loop {
        match reader.read_line(MAX_HEADER_BYTES)? {
            Some(line) if line.is_empty() => continue,
            Some(line) => break line,
            None => return Err(HttpError::Protocol("connection closed before response".to_string())),
        }
    };
    let status_text = String::from_utf8_lossy(&status_line);
    let mut parts = status_text.split_whitespace();
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/") {
        return Err(HttpError::Protocol(format!("invalid status line '{status_text}'")));
    }
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| HttpError::Protocol(format!("invalid status line '{status_text}'")))?;

    let mut headers = Vec::new();
    let mut header_bytes = 0usize;
    loop {
        let line = match reader.read_line(MAX_HEADER_BYTES)? {
            Some(line) => line,
            None => return Err(HttpError::Protocol("connection closed in headers".to_string())),
        };
        header_bytes += line.len() + 2;
        if header_bytes > MAX_HEADER_BYTES {
            return Err(HttpError::Protocol("response headers too large".to_string()));
        }
        if line.is_empty() {
            break;
        }
        let text = String::from_utf8_lossy(&line);
        if let Some((name, value)) = text.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }

    let header_value = |name: &str| -> Option<&str> {
        headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };

    let body = if (100..200).contains(&status) || status == 204 || status == 304 {
        Vec::new()
    } else if header_value("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false)
    {
        read_chunked(&mut reader)?
    } else if let Some(len) = header_value("content-length") {
        let len = len
            .trim()
            .parse::<usize>()
            .map_err(|_| HttpError::Protocol("invalid Content-Length".to_string()))?;
        reader.read_exact_n(len)?
    } else {
        reader.read_to_end()?
    };

    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn read_chunked<R: Read>(reader: &mut ResponseReader<'_, R>) -> Result<Vec<u8>, HttpError> {
    let mut out = Vec::new();
    loop {
        let line = reader
            .read_line(1024)?
            .ok_or_else(|| HttpError::Protocol("connection closed in chunked body".to_string()))?;
        let text = String::from_utf8_lossy(&line);
        let size_text = text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| HttpError::Protocol("invalid chunk size".to_string()))?;
        if size == 0 {
            // Trailers end with an empty line.
            loop {
                match reader.read_line(8192)? {
                    Some(trailer) if trailer.is_empty() => break,
                    Some(_) => continue,
                    None => break,
                }
            }
            return Ok(out);
        }
        if size > MAX_BODY_BYTES || out.len() + size > MAX_BODY_BYTES {
            return Err(HttpError::Protocol("response body too large".to_string()));
        }
        let chunk = reader.read_exact_n(size)?;
        out.extend_from_slice(&chunk);
        let terminator = reader.read_exact_n(2)?;
        if terminator != b"\r\n" {
            return Err(HttpError::Protocol("invalid chunk terminator".to_string()));
        }
    }
}
