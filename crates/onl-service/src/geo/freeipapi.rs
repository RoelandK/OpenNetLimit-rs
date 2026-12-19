use super::GeoIpOptions;
use crate::http_client::{HttpError, HttpRequest, HttpTransport, SimpleHttpClient};
use chrono::{DateTime, Duration, Utc};
use onl_core::models::{GeoIpInfo, GeoIpStatus};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration as StdDuration;

const MAX_CACHE_ENTRIES: usize = 4096;
const REQUEST_TIMEOUT: StdDuration = StdDuration::from_secs(10);

/// Injectable GeoIP resolver, mirroring `IGeoIpResolver`.
pub trait IGeoIpResolver: Send + Sync {
    fn resolve(&self, ip_address: IpAddr) -> GeoIpInfo;
    fn get_cached(&self, ip_address: IpAddr) -> Option<GeoIpInfo>;
    fn get_cached_results(&self) -> Vec<GeoIpInfo>;
}

type ClockFn = Box<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// FreeIPAPI-backed resolver with an in-memory TTL cache.
pub struct FreeIpApiGeoIpResolver {
    options: GeoIpOptions,
    transport: Arc<dyn HttpTransport>,
    cache: Mutex<HashMap<String, GeoIpInfo>>,
    now: ClockFn,
}

impl FreeIpApiGeoIpResolver {
    pub fn new(options: GeoIpOptions) -> Self {
        Self::with_transport(options, Arc::new(SimpleHttpClient::new()))
    }

    pub fn with_transport(options: GeoIpOptions, transport: Arc<dyn HttpTransport>) -> Self {
        Self::with_clock(options, transport, Box::new(Utc::now))
    }

    pub fn with_clock(
        options: GeoIpOptions,
        transport: Arc<dyn HttpTransport>,
        now: ClockFn,
    ) -> Self {
        Self {
            options,
            transport,
            cache: Mutex::new(HashMap::new()),
            now,
        }
    }

    pub fn options(&self) -> &GeoIpOptions {
        &self.options
    }

    /// Whether an address is non-public (loopback, private, link-local, CGNAT, unique-local,
    /// multicast/reserved, NAT64) and must not be sent to the provider.
    pub fn is_non_public_address(ip_address: IpAddr) -> bool {
        match ip_address {
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return Self::is_non_public_address(IpAddr::V4(v4));
                }
                Self::is_non_public_v6(v6)
            }
            IpAddr::V4(v4) => Self::is_non_public_v4(v4),
        }
    }

    fn is_non_public_v4(ip: Ipv4Addr) -> bool {
        let b = ip.octets();
        ip.is_loopback()
            || b[0] == 0
            || b[0] == 10
            || (b[0] == 100 && (64..=127).contains(&b[1]))
            || b[0] == 127
            || (b[0] == 172 && (16..=31).contains(&b[1]))
            || (b[0] == 192 && b[1] == 168)
            || (b[0] == 169 && b[1] == 254)
            || b[0] >= 224
            || ip.is_unspecified()
    }

    fn is_non_public_v6(ip: Ipv6Addr) -> bool {
        let b = ip.octets();
        ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || (b[0] == 0xFE && (b[1] & 0xC0) == 0x80)
            || (b[0] == 0xFE && (b[1] & 0xC0) == 0xC0)
            || (b[0] & 0xFE) == 0xFC
            || (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 && b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 && b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0)
            || (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B)
    }

    fn normalize_ip(ip: IpAddr) -> String {
        match ip {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => v4.to_string(),
                None => v6.to_string(),
            },
            IpAddr::V4(v4) => v4.to_string(),
        }
    }

    fn error(ip: &str, message: &str, now: DateTime<Utc>) -> GeoIpInfo {
        GeoIpInfo {
            ip_address: Some(ip.to_string()),
            status: GeoIpStatus::Error,
            error: Some(message.to_string()),
            checked_at: now,
            ..Default::default()
        }
    }

    fn cache_result(&self, ip: &str, result: &GeoIpInfo, now: DateTime<Utc>) {
        let mut cache = self.cache.lock();
        if cache.len() >= MAX_CACHE_ENTRIES {
            let ttl = chrono::Duration::from_std(self.options.cache_duration)
                .unwrap_or_else(|_| Duration::zero());
            cache.retain(|_, entry| now.signed_duration_since(entry.checked_at) < ttl);
            if cache.len() >= MAX_CACHE_ENTRIES {
                let mut entries: Vec<(String, DateTime<Utc>)> = cache
                    .iter()
                    .map(|(key, info)| (key.clone(), info.checked_at))
                    .collect();
                entries.sort_by_key(|(_, checked)| *checked);
                let remove_count = cache.len() - MAX_CACHE_ENTRIES + 1;
                for (key, _) in entries.into_iter().take(remove_count) {
                    cache.remove(&key);
                }
            }
        }
        let mut copy = result.clone();
        copy.from_cache = false;
        cache.insert(ip.to_string(), copy);
    }

    fn parse(ip: &str, body: &str, now: DateTime<Utc>) -> Result<GeoIpInfo, String> {
        let root: serde_json::Value =
            serde_json::from_str(body).map_err(|e| format!("invalid JSON: {e}"))?;
        let success = !matches!(root.get("success"), Some(serde_json::Value::Bool(false)));
        if !success {
            let message = root
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("GeoIP lookup failed");
            return Ok(Self::error(ip, message, now));
        }
        Ok(GeoIpInfo {
            ip_address: Some(ip.to_string()),
            status: GeoIpStatus::Located,
            country_name: get_string(&root, &["countryName", "country"]),
            country_code: get_string(&root, &["countryCode"]),
            region_name: get_string(&root, &["regionName", "region"]),
            city_name: get_string(&root, &["cityName", "city"]),
            latitude: get_f64(&root, &["latitude", "lat"]),
            longitude: get_f64(&root, &["longitude", "lon"]),
            time_zone: get_string(&root, &["timeZone", "timezone"]),
            asn: get_string(&root, &["asn"]),
            organization: get_string(&root, &["asnOrganization", "org", "isp"]),
            checked_at: now,
            ..Default::default()
        })
    }
}

impl IGeoIpResolver for FreeIpApiGeoIpResolver {
    fn resolve(&self, ip_address: IpAddr) -> GeoIpInfo {
        let ip = Self::normalize_ip(ip_address);
        let now = (self.now)();
        if !self.options.enabled {
            return GeoIpInfo {
                ip_address: Some(ip),
                status: GeoIpStatus::Disabled,
                error: Some("GeoIP lookup is disabled".to_string()),
                checked_at: now,
                ..Default::default()
            };
        }
        if Self::is_non_public_address(ip_address) {
            return GeoIpInfo {
                ip_address: Some(ip),
                status: GeoIpStatus::PrivateAddress,
                error: Some("Non-public address".to_string()),
                checked_at: now,
                ..Default::default()
            };
        }
        let ttl = chrono::Duration::from_std(self.options.cache_duration)
            .unwrap_or_else(|_| Duration::zero());
        if let Some(cached) = self.cache.lock().get(&ip).cloned() {
            if now.signed_duration_since(cached.checked_at) < ttl {
                let mut copy = cached;
                copy.from_cache = true;
                return copy;
            }
        }

        let url = join_endpoint(&self.options.endpoint, &escape_data_string(&ip));
        let request = HttpRequest::new("GET", url, REQUEST_TIMEOUT);
        match self.transport.send(&request) {
            Ok(response) if !(200..300).contains(&response.status) => {
                Self::error(&ip, &format!("GeoIP provider returned {}", response.status), (self.now)())
            }
            Ok(response) => {
                let parsed_at = (self.now)();
                match Self::parse(&ip, &response.text_lossy(), parsed_at) {
                    Ok(result) => {
                        self.cache_result(&ip, &result, parsed_at);
                        result
                    }
                    Err(message) => Self::error(&ip, &message, (self.now)()),
                }
            }
            Err(HttpError::Timeout) => {
                Self::error(&ip, "GeoIP provider didn't answer in time", (self.now)())
            }
            Err(e) => Self::error(&ip, &e.to_string(), (self.now)()),
        }
    }

    fn get_cached(&self, ip_address: IpAddr) -> Option<GeoIpInfo> {
        let ip = Self::normalize_ip(ip_address);
        self.cache.lock().get(&ip).cloned()
    }

    fn get_cached_results(&self) -> Vec<GeoIpInfo> {
        let mut results: Vec<GeoIpInfo> = self.cache.lock().values().cloned().collect();
        results.sort_by(|a, b| b.checked_at.cmp(&a.checked_at));
        results
    }
}

fn get_string(root: &serde_json::Value, names: &[&str]) -> Option<String> {
    for name in names {
        if let Some(value) = root.get(*name).and_then(|v| v.as_str()) {
            return Some(value.to_string());
        }
    }
    None
}

fn get_f64(root: &serde_json::Value, names: &[&str]) -> Option<f64> {
    for name in names {
        if let Some(value) = root.get(*name) {
            if let Some(number) = value.as_f64() {
                return Some(number);
            }
        }
    }
    None
}

/// Joins the IP path segment onto the configured endpoint like .NET's `HttpClient` BaseAddress
/// rules: with a trailing slash it is appended, otherwise the last path segment is replaced.
pub(crate) fn join_endpoint(endpoint: &str, segment: &str) -> String {
    if endpoint.ends_with('/') {
        return format!("{endpoint}{segment}");
    }
    let after_scheme = endpoint.find("://").map(|i| i + 3).unwrap_or(0);
    match endpoint[after_scheme..].rfind('/') {
        Some(pos) => format!("{}/{segment}", &endpoint[..after_scheme + pos]),
        None => format!("{endpoint}/{segment}"),
    }
}

/// `Uri.EscapeDataString`: keeps RFC 3986 unreserved characters and percent-encodes the rest.
pub(crate) fn escape_data_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}
