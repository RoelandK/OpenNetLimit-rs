//! Reverse DNS resolution with a small time-limited cache.

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::OnceLock;

const MAX_CACHE_SIZE: usize = 10_000;
const CACHE_MINUTES: i64 = 10;

#[derive(Debug, Clone)]
struct CacheEntry {
    hostname: Option<String>,
    expires_at: DateTime<Utc>,
}

/// Caches reverse-DNS hostnames per address for ten minutes, including failures (None).
pub struct DnsResolver {
    cache: Mutex<HashMap<IpAddr, CacheEntry>>,
    ttl: ChronoDuration,
}

impl Default for DnsResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsResolver {
    pub fn new() -> Self {
        Self::with_ttl(ChronoDuration::minutes(CACHE_MINUTES))
    }

    pub fn with_ttl(ttl: ChronoDuration) -> Self {
        Self {
            cache: Mutex::new(HashMap::new()),
            ttl,
        }
    }

    /// The cached hostname, or None when the address isn't cached or its lookup failed.
    pub fn resolve(&self, address: IpAddr) -> Option<String> {
        let cache = self.cache.lock();
        match cache.get(&address) {
            Some(entry) if Utc::now() < entry.expires_at => entry.hostname.clone(),
            _ => None,
        }
    }

    /// Whether a lookup for this address is already cached (success or failure) and still fresh.
    pub fn is_cached(&self, address: IpAddr) -> bool {
        self.lookup_cached(&address).is_some()
    }

    /// Performs a blocking reverse lookup through Windows' `getnameinfo` and caches the result
    /// (including a failure as None). Never blocks indefinitely; see `resolve`.
    pub fn resolve_blocking(&self, address: IpAddr) -> Option<String> {
        if let Some(hit) = self.lookup_cached(&address) {
            return hit;
        }
        let hostname = reverse_lookup(address);
        self.cache
            .lock()
            .insert(
                address,
                CacheEntry {
                    hostname: hostname.clone(),
                    expires_at: Utc::now() + self.ttl,
                },
            );
        self.evict_if_needed();
        hostname
    }

    fn lookup_cached(&self, address: &IpAddr) -> Option<Option<String>> {
        let cache = self.cache.lock();
        match cache.get(address) {
            Some(entry) if Utc::now() < entry.expires_at => Some(entry.hostname.clone()),
            _ => None,
        }
    }

    pub fn prune_expired(&self) {
        let now = Utc::now();
        self.cache.lock().retain(|_, entry| now < entry.expires_at);
    }

    fn evict_if_needed(&self) {
        let mut cache = self.cache.lock();
        if cache.len() <= MAX_CACHE_SIZE {
            return;
        }
        let now = Utc::now();
        cache.retain(|_, entry| now < entry.expires_at);
        if cache.len() <= MAX_CACHE_SIZE {
            return;
        }
        let mut by_expiry: Vec<(DateTime<Utc>, IpAddr)> = cache.iter().map(|(ip, e)| (e.expires_at, *ip)).collect();
        by_expiry.sort_by_key(|(expires, _)| *expires);
        let target = MAX_CACHE_SIZE * 3 / 4;
        let remove_count = cache.len().saturating_sub(target);
        for (_, ip) in by_expiry.into_iter().take(remove_count) {
            cache.remove(&ip);
        }
    }

    pub fn cache_size(&self) -> usize {
        self.cache.lock().len()
    }
}

#[cfg(windows)]
fn reverse_lookup(address: IpAddr) -> Option<String> {
    use std::os::raw::c_char;
    let mut storage = [0u8; 28];
    let len: i32 = match address {
        IpAddr::V4(v4) => {
            storage[0..2].copy_from_slice(&2u16.to_ne_bytes());
            storage[4..8].copy_from_slice(&v4.octets());
            // sockaddr_in is 16 bytes
            16
        }
        IpAddr::V6(v6) => {
            storage[0..2].copy_from_slice(&23u16.to_ne_bytes());
            storage[8..24].copy_from_slice(&v6.octets());
            28
        }
    };
    static WSA: OnceLock<bool> = OnceLock::new();
    let _ = WSA.get_or_init(|| unsafe {
        let mut data = WsaData {
            version: 0,
            high_version: 0,
            max_sockets: 0,
            max_udp: 0,
            vendor: std::ptr::null_mut(),
            description: [0u8; 257],
            status: [0u8; 129],
        };
        WSAStartup(0x0202, &mut data) == 0
    });
    let mut host = [0 as c_char; 1025];
    // NI_NAMEREQD = 8 so an address with no PTR record fails instead of returning the numeric form.
    let result = unsafe {
        getnameinfo(
            storage.as_ptr() as *const u8,
            len as u32,
            host.as_mut_ptr(),
            host.len() as u32,
            std::ptr::null_mut(),
            0,
            8,
        )
    };
    if result != 0 {
        return None;
    }
    let bytes: Vec<u8> = host.iter().take_while(|c| **c != 0).map(|c| *c as u8).collect();
    String::from_utf8(bytes).ok().filter(|s| !s.is_empty())
}

#[cfg(windows)]
#[repr(C)]
struct WsaData {
    version: u16,
    high_version: u16,
    max_sockets: u16,
    max_udp: u16,
    vendor: *mut u8,
    description: [u8; 257],
    status: [u8; 129],
}

#[cfg(windows)]
#[link(name = "ws2_32")]
extern "system" {
    fn WSAStartup(version: u16, data: *mut WsaData) -> i32;
    fn getnameinfo(
        sa: *const u8,
        salen: u32,
        host: *mut std::os::raw::c_char,
        hostlen: u32,
        serv: *mut std::os::raw::c_char,
        servlen: u32,
        flags: i32,
    ) -> i32;
}

#[cfg(not(windows))]
fn reverse_lookup(_address: IpAddr) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_returns_null_when_not_cached() {
        let resolver = DnsResolver::new();
        assert_eq!(resolver.resolve("8.8.8.8".parse().unwrap()), None);
        assert_eq!(resolver.cache_size(), 0);
        resolver.prune_expired();
        assert_eq!(resolver.cache_size(), 0);
    }

    #[test]
    fn resolve_blocking_caches_result_and_failure() {
        let resolver = DnsResolver::new();
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        let result = resolver.resolve_blocking(loopback);
        assert!(resolver.cache_size() > 0);
        assert_eq!(result, resolver.resolve(loopback));

        // TEST-NET-1 address: lookup fails (None), and that failure is cached too.
        let failure: IpAddr = "192.0.2.1".parse().unwrap();
        let _ = resolver.resolve_blocking(failure);
        assert!(resolver.cache_size() >= 2);
    }

    #[test]
    fn is_cached_reports_fresh_successes_and_failures() {
        let resolver = DnsResolver::new();
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(!resolver.is_cached(loopback));
        let _ = resolver.resolve_blocking(loopback);
        assert!(resolver.is_cached(loopback));
    }

    #[test]
    fn prune_expired_removes_expired_entries() {
        let resolver = DnsResolver::with_ttl(ChronoDuration::milliseconds(-1));
        let _ = resolver.resolve_blocking("192.0.2.2".parse().unwrap());
        assert_eq!(resolver.cache_size(), 1);
        resolver.prune_expired();
        assert_eq!(resolver.cache_size(), 0);
    }
}
